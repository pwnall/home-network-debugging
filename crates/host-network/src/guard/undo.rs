//! What there was before a change, and how to get back to it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::time::{Instant, sleep};

use super::{Change, Record, verify_stored};
use crate::error::{Error, Result};
use crate::manager::{ActiveProfile, Device, DeviceState, Manager, Profile, Storage, is_software};
use crate::profile::Settings;

/// How often something is done that works, but does not last.
const TRIES: u32 = 3;
/// What is counted of secrets that were put back.
const OLD_SECRETS: &str = "the old secrets";
/// How many looks in a row have to find nothing if a request was not answered.
const LOOKS_AFTER_SILENCE: u32 = 10;
/// Adapters that NetworkManager may start to use because of a change.
const KINDS: [&str; 3] = ["ethernet", "wifi", "dummy"];

/// What there was before a change.
#[derive(Debug)]
pub(super) struct Before {
    /// The changed profile.
    profile: Option<Profile>,
    /// Its secrets, if the change contains one.
    pub(super) secrets: Settings,
    /// Whether the change contains a secret.
    changes_secrets: bool,
    /// The profile that the change adds.
    added: Option<String>,
    /// The profiles that adapters can use differently because of the change.
    touched: BTreeSet<String>,
    /// The adapters that the change is about.
    targets: BTreeSet<String>,
    adapters: Vec<AdapterBefore>,
}

#[derive(Debug)]
struct AdapterBefore {
    interface: String,
    active: Option<ActiveProfile>,
    /// Whether NetworkManager deletes the profile when it is not used any more.
    passing: bool,
    /// The settings that it had, which can differ from those of the profile.
    applied: Option<Settings>,
    autoconnect: bool,
}

impl Before {
    fn adapter(&self, interface: &str) -> Option<&AdapterBefore> {
        let mut adapters = self.adapters.iter();
        adapters.find(|adapter| adapter.interface == interface)
    }

    /// The adapters that have to go back to what they used: those that the change is about, and those that used
    /// one of its profiles.
    fn involved(&self) -> BTreeSet<String> {
        let users = self.adapters.iter().filter(|adapter| {
            let active = adapter.active.as_ref();
            active.is_some_and(|active| self.touched.contains(&active.uuid))
        });
        users
            .map(|adapter| adapter.interface.clone())
            .chain(self.targets.iter().cloned())
            .collect()
    }

    /// The adapters of the change that something else than NetworkManager configured. Once NetworkManager does,
    /// there is no way back.
    fn passing(&self) -> impl Iterator<Item = &AdapterBefore> {
        let involved = self.involved();
        let adapters = self.adapters.iter();
        adapters.filter(move |adapter| adapter.passing && involved.contains(&adapter.interface))
    }

    /// What cannot be put back, and why.
    pub(super) fn warnings(&self) -> Vec<String> {
        self.passing().map(AdapterBefore::is_lost).collect()
    }
}

impl AdapterBefore {
    /// What is wrong if NetworkManager configures an adapter that it did not configure before.
    fn is_lost(&self) -> String {
        format!(
            "{} was not configured by NetworkManager, which cannot be put back",
            self.interface
        )
    }

    /// Whether the adapter used another profile, or none.
    fn did_not_use(&self, uuid: &str) -> bool {
        let active = self.active.as_ref();
        active.is_none_or(|active| active.uuid != uuid)
    }
}

impl Manager {
    /// Finds out what there is before a change.
    pub(super) async fn before(&self, change: &Change) -> Result<Before> {
        let devices = self.devices().await?;
        let profiles = self.profiles().await?;
        let added = match change {
            Change::Add { settings, .. } => Some(new_uuid(settings, &profiles)?),
            _ => None,
        };
        let profile = match change {
            Change::Update { profile, .. } => Some(self.unchanged(profile).await?),
            _ => None,
        };
        let secrets = match &profile {
            Some(profile) => self.present_secrets(profile, change).await?,
            None => Settings::new(),
        };
        let targets: BTreeSet<_> = target(change).into_iter().collect();
        let touched = touched(change, &devices)?;
        let mut adapters = Vec::new();
        for device in devices {
            let active = device.active.as_ref();
            let uses_it = active.is_some_and(|active| touched.contains(&active.uuid));
            let involved = uses_it || targets.contains(&device.interface);
            if involved || KINDS.contains(&device.kind.as_str()) {
                adapters.push(self.adapter_before(device, involved, &profiles).await?);
            }
        }
        Ok(Before {
            changes_secrets: change.settings().is_some_and(Settings::has_secrets),
            profile,
            secrets,
            added,
            touched,
            targets,
            adapters,
        })
    }

    /// Reads a profile again. Somebody else must not have changed it.
    async fn unchanged(&self, profile: &Profile) -> Result<Profile> {
        let now = self.profile(&profile.uuid).await?;
        if now.version != profile.version {
            return Err(Error::Unsupported(format!(
                "the profile {:?} was changed by somebody else in the meantime",
                profile.id
            )));
        }
        Ok(now)
    }

    /// The secrets that a change would replace. NetworkManager forgets all secrets if it is sent a new one.
    pub(super) async fn present_secrets(
        &self,
        profile: &Profile,
        change: &Change,
    ) -> Result<Settings> {
        let changed = change.settings().map(Settings::secret_sections);
        let changed = changed.unwrap_or_default();
        if changed.is_empty() {
            return Ok(Settings::new());
        }
        let refused = |why: &str| {
            Error::Unsupported(format!(
                "the secrets of {:?} could not be put back, as they cannot be read: {why}",
                profile.id
            ))
        };
        let found = self.secrets(profile).await;
        let found = found.map_err(|error| refused(&error.chain()))?;
        let mut old = changed
            .iter()
            .filter(|section| profile.settings.has_section(section));
        let all = old.all(|section| found.has_section(section));
        if !all && profile.settings.needs_secrets() {
            return Err(refused("NetworkManager does not have them"));
        }
        Ok(found)
    }

    async fn adapter_before(
        &self,
        device: Device,
        involved: bool,
        profiles: &[Profile],
    ) -> Result<AdapterBefore> {
        let applied = match device.active {
            Some(_) => self.applied(&device.interface).await,
            None => Ok((Settings::new(), 0)),
        };
        let applied = match applied {
            Ok((settings, _)) => Some(settings),
            Err(error) if involved && is_up(&device) => return Err(error),
            // It was not up, or only matters if it is used differently later.
            Err(_) => None,
        };
        let active = device.active;
        let profile = active.as_ref().and_then(|active| {
            let mut profiles = profiles.iter();
            profiles.find(|profile| profile.uuid == active.uuid)
        });
        Ok(AdapterBefore {
            interface: device.interface,
            passing: profile.is_some_and(Profile::is_passing),
            applied: applied.filter(|_| active.is_some()),
            active,
            autoconnect: device.autoconnect,
        })
    }
}

/// What identifies a new profile. Undoing the change deletes it, so it must not be one that is there already.
fn new_uuid(settings: &Settings, profiles: &[Profile]) -> Result<String> {
    let id = settings.id().unwrap_or_default();
    let Some(uuid) = settings.uuid() else {
        return Err(Error::Unsupported(format!(
            "the new profile {id:?} needs a UUID, so that it can be found again"
        )));
    };
    match profiles.iter().find(|profile| profile.uuid == uuid) {
        None => Ok(uuid.to_owned()),
        Some(there) => Err(Error::Unsupported(format!(
            "the new profile {id:?} has the same UUID as {:?}, which is there already",
            there.id
        ))),
    }
}

fn is_up(device: &Device) -> bool {
    device.active.as_ref().is_some_and(|active| active.up)
}

/// The adapter that a change names.
fn target(change: &Change) -> Option<String> {
    match change {
        Change::Update { activate_on, .. } | Change::Add { activate_on, .. } => activate_on.clone(),
        Change::Activate { interface, .. }
        | Change::Reapply { interface, .. }
        | Change::Disconnect { interface, .. } => Some(interface.clone()),
    }
}

/// The profiles that adapters can use differently because of a change.
fn touched(change: &Change, devices: &[Device]) -> Result<BTreeSet<String>> {
    let uuid = match change {
        Change::Update { profile, .. } | Change::Activate { profile, .. } => {
            Some(profile.uuid.clone())
        }
        Change::Add { settings, .. } => settings.uuid().map(str::to_owned),
        Change::Reapply { interface, .. } => {
            let device = devices
                .iter()
                .find(|device| device.interface == *interface)
                .ok_or_else(|| Error::NoSuchAdapter(interface.clone()))?;
            let active = device
                .active
                .as_ref()
                .ok_or_else(|| Error::Unsupported(format!("{interface} does not use a profile")))?;
            Some(active.uuid.clone())
        }
        Change::Disconnect { .. } => None,
    };
    Ok(uuid.into_iter().collect())
}

/// What one look found.
#[derive(Debug, Default)]
struct Look {
    /// Whether something was not as before.
    found: bool,
    /// What could not be put back yet.
    problems: Vec<String>,
}

impl Look {
    fn note(&mut self, result: Result<()>) {
        if let Err(error) = result {
            self.problems.push(error.chain());
        }
    }
}

/// The way back.
pub(super) struct Undo<'a> {
    manager: &'a Manager,
    before: &'a Before,
    /// What the change changed in the profile.
    keys: BTreeSet<(String, String)>,
    /// Whether something was stored, or may have been.
    stored: bool,
    /// Whether adapters can have got the change.
    brought_up: bool,
    /// Whether the change can still be carried out later.
    unanswered: bool,
    /// The adapters that have to go back to what they used.
    involved: BTreeSet<String>,
    /// Those of them that have nothing to go back to.
    idle: BTreeSet<String>,
    /// Whether the profile's settings are put back.
    settings_right: bool,
    /// Whether the old secrets are put back, as far as that cannot be found out.
    secrets_stored: bool,
    /// Whether the adapter uses the old secrets.
    secrets_used: bool,
    /// Adapters that were not completely up before. It is only asked for that once.
    requested: BTreeSet<String>,
    /// Adapters that did not come up with the profile that they used.
    failed: BTreeSet<String>,
    tries: BTreeMap<String, u32>,
    /// What cannot be put back.
    lost: BTreeSet<String>,
}

impl<'a> Undo<'a> {
    pub(super) fn new(
        manager: &'a Manager,
        before: &'a Before,
        change: &Change,
        record: &Record,
    ) -> Self {
        let mut keys = BTreeSet::new();
        if let (Change::Update { settings, .. }, Some(old)) = (change, &before.profile) {
            keys = old.settings.changed_keys(settings);
            if let Some(stored) = &record.settings {
                keys.extend(old.settings.changed_keys(stored));
            }
        }
        let mut undo = Self {
            manager,
            before,
            keys,
            stored: record.stored,
            // If a request to store something was not answered, adapters have not got anything.
            brought_up: record.brought_up,
            unanswered: record.unanswered,
            involved: before.involved(),
            idle: BTreeSet::new(),
            settings_right: true,
            secrets_stored: false,
            secrets_used: false,
            requested: BTreeSet::new(),
            failed: BTreeSet::new(),
            tries: BTreeMap::new(),
            lost: BTreeSet::new(),
        };
        undo.lose_what_passes();
        undo
    }

    /// NetworkManager takes adapters over that it did not configure, as soon as their profile is changed or
    /// another one is used.
    fn lose_what_passes(&mut self) {
        for adapter in self.before.passing() {
            let mut active = adapter.active.iter();
            let changed = self.stored && active.any(|active| self.is_changed(&active.uuid));
            if changed || self.brought_up {
                self.lost.insert(adapter.is_lost());
            }
        }
    }

    /// Puts things back, for as long as it takes. The error says what is not as it was.
    pub(super) async fn run(
        mut self,
        retry: Duration,
        give_up: Duration,
        progress: &mut impl FnMut(&str),
    ) -> Result<(), String> {
        let deadline = Instant::now().checked_add(give_up);
        let wanted = if self.unanswered {
            LOOKS_AFTER_SILENCE
        } else {
            1
        };
        let (mut clean, mut overtime) = (0, 0);
        loop {
            let look = self.look().await;
            let late = deadline.is_some_and(|deadline| Instant::now() >= deadline);
            let good = !look.found && look.problems.is_empty();
            clean = if good { clean + 1 } else { 0 };
            if clean >= wanted || (good && late) {
                return self.outcome(Vec::new());
            }
            if late && !look.problems.is_empty() {
                let mut problems = look.problems;
                problems.extend(self.leave_all().await);
                return self.outcome(problems);
            }
            if late && overtime >= TRIES {
                return self.outcome(vec!["it does not stay as it was".to_owned()]);
            }
            overtime += u32::from(late);
            for problem in look.problems {
                progress(&format!("cannot undo it yet: {problem}"));
            }
            sleep(retry).await;
        }
    }

    fn outcome(self, mut problems: Vec<String>) -> Result<(), String> {
        problems.extend(self.lost);
        match problems.is_empty() {
            true => Ok(()),
            false => Err(problems.join("; ")),
        }
    }

    fn lose(&mut self, what: String) {
        self.lost.insert(what);
    }

    /// Remembers that something was done.
    fn count(&mut self, what: &str) {
        *self.tries.entry(what.to_owned()).or_default() += 1;
    }

    /// Whether it is no use to do something once more.
    fn is_futile(&self, what: &str) -> bool {
        self.tries.get(what).is_some_and(|tries| *tries >= TRIES)
    }

    /// Compares everything with what it was, and puts back what differs.
    async fn look(&mut self) -> Look {
        let mut look = Look::default();
        let found = self.find_involved().await;
        look.note(found);
        let settings = self.put_back_settings(&mut look).await;
        self.settings_right = settings.is_ok();
        look.note(settings);
        // Adapters that used a profile come first. A profile that goes back to its adapter leaves the others by
        // itself.
        for interface in self.involved.clone() {
            let adapter = self.put_back_adapter(&interface, &mut look).await;
            look.note(adapter);
        }
        // Deleting a profile takes adapters down too, and lets NetworkManager use them again at once.
        for interface in self.idle.clone() {
            let blocked = self.block(&interface, &mut look).await;
            look.note(blocked);
        }
        // Only now, so that the adapter is not without any profile for longer than it has to be.
        let deleted = self.delete_added(&mut look).await;
        let gone = deleted.is_ok();
        look.note(deleted);
        for interface in self.idle.clone() {
            let down = self.take_down(&interface, gone, &mut look).await;
            look.note(down);
        }
        // The steps above change it, also if they fail later.
        for interface in &self.involved {
            let usable = self.put_back_autoconnect(interface).await;
            look.found |= usable.as_ref().is_ok_and(|changed| *changed);
            look.note(usable.map(|_| ()));
        }
        look
    }

    /// Adds the adapters that use one of the change's profiles now, and did not before.
    async fn find_involved(&mut self) -> Result<()> {
        for device in self.manager.devices().await? {
            if self.uses_the_change(&device) {
                self.involved.insert(device.interface);
            }
        }
        Ok(())
    }

    /// Whether an adapter uses one of the change's profiles, and did not before.
    fn uses_the_change(&self, device: &Device) -> bool {
        let before = self.before.adapter(&device.interface);
        let mut active = device.active.iter();
        active.any(|active| {
            self.is_touched(&active.uuid)
                && before.is_none_or(|before| before.did_not_use(&active.uuid))
        })
    }

    /// `None` if it is not there at the moment.
    async fn device(&self, interface: &str) -> Result<Option<Device>> {
        match self.manager.device(interface).await {
            Err(Error::NoSuchAdapter(_)) => Ok(None),
            device => device.map(Some),
        }
    }

    fn is_touched(&self, uuid: &str) -> bool {
        self.before.touched.contains(uuid)
    }

    fn is_changed(&self, uuid: &str) -> bool {
        let changed = self.before.profile.as_ref();
        changed.is_some_and(|profile| profile.uuid == uuid)
    }

    /// Puts back what the change changed in the profile. What somebody else changed stays.
    async fn put_back_settings(&mut self, look: &mut Look) -> Result<()> {
        let before = self.before;
        let Some(old) = before.profile.as_ref().filter(|_| self.stored) else {
            return Ok(());
        };
        let now = match self.manager.profile(&old.uuid).await {
            Err(Error::NoSuchProfile(_)) => {
                self.lose(format!("somebody deleted the profile {:?}", old.id));
                return Ok(());
            }
            now => now?,
        };
        let mut wanted = now.settings.clone();
        wanted.revert(&self.keys, &old.settings);
        let mut secrets = self.needs_secrets(&now).await;
        if secrets && self.is_futile(OLD_SECRETS) {
            self.lose(format!(
                "the profile {:?} has other secrets than before",
                old.id
            ));
            secrets = false;
        }
        let storage = match (old.in_memory, now.in_memory) {
            (true, false) if old.generated => Storage::MemoryOnly,
            (false, true) => Storage::Disk,
            (true, false) => {
                self.lose(format!("the profile {:?} is on disk now", old.id));
                Storage::Keep
            }
            _ => Storage::Keep,
        };
        let differs = !wanted.diff(&now.settings).is_empty();
        if !differs && !secrets && storage == Storage::Keep {
            return Ok(());
        }
        if secrets {
            wanted.add_hidden(&before.secrets);
        }
        look.found = true;
        let stored = self.manager.update(&now, &wanted, storage).await?;
        if secrets {
            self.count(OLD_SECRETS);
            // Without any secret, NetworkManager keeps the ones that it has.
            if !wanted.has_secrets() && self.needs_secrets(&stored).await {
                self.manager.clear_secrets(&stored).await?;
            }
            self.secrets_stored = true;
        }
        let verified = verify_stored(&wanted, &stored, &now.settings);
        let what = "the profile's settings";
        match verified {
            Err(error) if self.is_futile(what) => {
                // It does not get better. The adapters are more important.
                self.lose(error.chain());
                look.found = false;
                Ok(())
            }
            verified => {
                self.count(what);
                verified
            }
        }
    }

    /// Whether the profile has other secrets than before.
    async fn needs_secrets(&self, now: &Profile) -> bool {
        if !self.before.changes_secrets {
            return false;
        }
        match self.manager.secrets(now).await {
            Ok(secrets) => secrets != self.before.secrets,
            Err(_) => !self.secrets_stored,
        }
    }

    /// Takes an adapter back to the profile that it used. If it used none, that is for later.
    async fn put_back_adapter(&mut self, interface: &str, look: &mut Look) -> Result<()> {
        let before = self.before;
        let adapter = before.adapter(interface);
        match adapter.and_then(|adapter| Some((adapter, adapter.active.as_ref()?))) {
            Some((adapter, active)) => {
                let now = self.device(interface).await?;
                self.put_back_use(adapter, active, now, look).await
            }
            None => {
                self.idle.insert(interface.to_owned());
                Ok(())
            }
        }
    }

    /// Keeps NetworkManager from using an adapter by itself that it must not use.
    async fn block(&self, interface: &str, look: &mut Look) -> Result<()> {
        let adapter = self.before.adapter(interface);
        if adapter.is_none_or(|adapter| adapter.autoconnect) {
            return Ok(());
        }
        let device = self.device(interface).await?;
        if device.is_some_and(|device| device.autoconnect && self.uses_the_change(&device)) {
            look.found = true;
            self.manager.set_autoconnect(interface, false).await?;
        }
        Ok(())
    }

    /// Takes an adapter down that uses one of the change's profiles, and had nothing to go back to. What
    /// NetworkManager started by itself in the meantime is left alone.
    async fn take_down(&mut self, interface: &str, gone: bool, look: &mut Look) -> Result<()> {
        let Some(device) = self.device(interface).await? else {
            return Ok(());
        };
        let mut active = device.active.iter();
        // It is going down already, as its profile was deleted.
        let deleted = gone && active.any(|now| Some(&now.uuid) == self.before.added.as_ref());
        if deleted || !self.uses_the_change(&device) {
            return Ok(());
        }
        self.leave(&device, look).await
    }

    /// Takes an adapter down that uses one of the change's profiles, and did not before. NetworkManager does not
    /// use the profile by itself then, but only using it can change that.
    async fn leave(&mut self, device: &Device, look: &mut Look) -> Result<()> {
        let interface = &device.interface;
        if self.is_futile(interface) {
            let id = device.active.as_ref().map(|active| active.id.as_str());
            let id = id.unwrap_or_default();
            self.lose(format!("{interface} keeps using {id:?}"));
            return Ok(());
        }
        look.found = true;
        self.manager.disconnect(interface).await?;
        self.count(interface);
        Ok(())
    }

    /// Takes all adapters down that use one of the change's profiles, as they cannot go back to what they used.
    /// Returns what does not work.
    async fn leave_all(&self) -> Vec<String> {
        let mut look = Look::default();
        for interface in &self.involved {
            let left = self.leave_at_last(interface).await;
            look.note(left);
            let usable = self.put_back_autoconnect(interface).await;
            look.note(usable.map(|_| ()));
        }
        look.problems
    }

    async fn leave_at_last(&self, interface: &str) -> Result<()> {
        match self.device(interface).await? {
            Some(device) if self.uses_the_change(&device) => {
                self.manager.disconnect(interface).await
            }
            _ => Ok(()),
        }
    }

    /// Lets NetworkManager use an adapter by itself if it could before, and only then. Returns whether that was
    /// not so.
    async fn put_back_autoconnect(&self, interface: &str) -> Result<bool> {
        let Some(adapter) = self.before.adapter(interface) else {
            return Ok(false);
        };
        let device = self.device(interface).await?;
        let differs = device.is_some_and(|device| device.autoconnect != adapter.autoconnect);
        if differs {
            let on = adapter.autoconnect;
            self.manager.set_autoconnect(interface, on).await?;
        }
        Ok(differs)
    }

    /// Goes back to the profile that an adapter used, with the settings that it had.
    async fn put_back_use(
        &mut self,
        adapter: &AdapterBefore,
        active: &ActiveProfile,
        now: Option<Device>,
        look: &mut Look,
    ) -> Result<()> {
        let current = now.as_ref().and_then(|device| device.active.as_ref());
        let Some(current) = current.filter(|current| current.uuid == active.uuid) else {
            return self.use_again(adapter, active, now, look).await;
        };
        // The old secrets have to be tried, as far as the new ones were. Nothing shows which ones are in use.
        let secrets = self.before.changes_secrets && self.is_changed(&active.uuid);
        if secrets && self.brought_up && self.settings_right && !self.secrets_used {
            return self.use_again(adapter, active, now, look).await;
        }
        if active.up && !current.up {
            let coming = now.as_ref().map(|device| device.state) == Some(DeviceState::Connecting);
            if coming && self.applied_diff(adapter).await?.is_empty() {
                let interface = &adapter.interface;
                look.found = true;
                look.problems.push(format!("{interface} is not up yet"));
                return Ok(());
            }
            return self.use_again(adapter, active, now, look).await;
        }
        self.put_back_applied(adapter, active, look).await
    }

    /// Uses the profile that an adapter used.
    async fn use_again(
        &mut self,
        adapter: &AdapterBefore,
        active: &ActiveProfile,
        now: Option<Device>,
        look: &mut Look,
    ) -> Result<()> {
        let interface = &adapter.interface;
        let profile = match self.manager.profile(&active.uuid).await {
            Err(Error::NoSuchProfile(_)) => {
                let name = &active.id;
                self.lose(format!(
                    "the profile {name:?} that {interface} used does not exist any more"
                ));
                self.idle.insert(interface.clone());
                return Ok(());
            }
            profile => profile?,
        };
        let obstacle = match &now {
            None if !is_software(&profile.settings) => Some("there is no such adapter"),
            Some(device) => match device.state {
                DeviceState::Unavailable => Some("it has no link"),
                DeviceState::Unmanaged => Some("NetworkManager does not manage it"),
                _ => None,
            },
            None => None,
        };
        if let Some(why) = obstacle {
            // It can be gone later, for example when a device has restarted.
            let what = format!("{interface} does not use {:?}: {why}", active.id);
            look.problems.push(what);
            return Ok(());
        }
        if self.is_changed(&active.uuid) && !self.settings_right {
            // It would come up with the settings that are to be undone.
            look.found = true;
            return Ok(());
        }
        // If the old profile does not come up, NetworkManager must not go back to the one that is to be undone.
        // That can be later, when nobody looks any more.
        let doubtful = !active.up || self.failed.contains(interface);
        if let Some(device) = now.filter(|device| doubtful && self.uses_the_change(device)) {
            self.leave(&device, look).await?;
        }
        if active.up {
            look.found = true;
            let used = self.manager.activate(&profile, Some(interface)).await;
            if used.is_err() {
                self.failed.insert(interface.clone());
            }
            used?;
        } else if self.requested.insert(interface.clone()) {
            look.found = true;
            let request = self.manager.request_activation(&profile, Some(interface));
            if let Err(error) = request.await {
                self.lose(error.chain());
            }
        }
        self.secrets_used |= self.is_changed(&active.uuid);
        Ok(())
    }

    /// Gives an adapter the settings that it had, which can differ from those of its profile.
    async fn put_back_applied(
        &mut self,
        adapter: &AdapterBefore,
        active: &ActiveProfile,
        look: &mut Look,
    ) -> Result<()> {
        let interface = &adapter.interface;
        let Some(wanted) = &adapter.applied else {
            return Ok(());
        };
        let differing = self.applied_diff(adapter).await?;
        if differing.is_empty() {
            return Ok(());
        }
        let what = format!("{interface} differs from before");
        if self.is_futile(&what) {
            self.lose(format!("{what}: {}", differing.join(", ")));
            return Ok(());
        }
        look.found = true;
        let reapplied = self.manager.reapply_with(interface, wanted, 0).await;
        let Err(error) = reapplied else {
            self.count(&what);
            return Ok(());
        };
        if self.is_changed(&active.uuid) && !self.settings_right {
            return Err(error);
        }
        let profile = self.manager.profile(&active.uuid).await?;
        if active.up {
            self.manager.activate(&profile, Some(interface)).await?;
        } else {
            let request = self.manager.request_activation(&profile, Some(interface));
            request.await?;
        }
        self.count(&what);
        Ok(())
    }

    /// The names of the settings that an adapter had, and does not have any more.
    async fn applied_diff(&self, adapter: &AdapterBefore) -> Result<Vec<String>> {
        let Some(wanted) = &adapter.applied else {
            return Ok(Vec::new());
        };
        let (now, _) = self.manager.applied(&adapter.interface).await?;
        let diffs = wanted.diff_applied(&now);
        Ok(diffs.into_iter().map(|diff| diff.name).collect())
    }

    async fn delete_added(&mut self, look: &mut Look) -> Result<()> {
        // If it was refused, a profile with this UUID is somebody else's.
        let Some(added) = self.before.added.as_ref().filter(|_| self.stored) else {
            return Ok(());
        };
        match self.manager.profile(added).await {
            Ok(profile) => {
                look.found = true;
                self.manager.delete(&profile).await
            }
            Err(Error::NoSuchProfile(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }
}
