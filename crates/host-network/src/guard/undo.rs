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
/// What is counted of an added profile that stays on disk.
const TAMED: &str = "the added profile";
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
            Change::Update { profile, .. } | Change::Store { profile, .. } => {
                Some(self.unchanged(profile).await?)
            }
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

/// The profile that a change stored or used, and that nothing used before. That makes NetworkManager use it by
/// itself, even if it had given up on it. If it was used, also if NetworkManager was told not to.
fn revived(before: &Before, change: &Change, record: &Record) -> Option<String> {
    let (uuid, happened) = match change {
        Change::Add { .. } => (before.added.as_ref()?, record.stored),
        Change::Update { profile, .. } | Change::Store { profile, .. } => {
            (&profile.uuid, record.stored)
        }
        Change::Activate { profile, .. } => (&profile.uuid, record.brought_up),
        Change::Reapply { .. } | Change::Disconnect { .. } => return None,
    };
    let mut adapters = before.adapters.iter();
    let idle = adapters.all(|adapter| adapter.did_not_use(uuid));
    (happened && idle).then(|| uuid.clone())
}

/// The adapter that NetworkManager can use by itself because of a change. Using a profile on it lets it do so too.
fn opened(before: &Before, change: &Change, record: &Record) -> Option<String> {
    let opens = matches!(
        change,
        Change::Disconnect {
            autoconnect: true,
            ..
        }
    );
    let interface = target(change).filter(|_| record.brought_up)?;
    let adapter = before.adapter(&interface)?;
    let differs = !adapter.autoconnect || (opens && adapter.active.is_some());
    differs.then_some(interface)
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

/// The profile that an adapter uses, unless it is going down already.
fn used(device: &Device) -> Option<&ActiveProfile> {
    let down = device.state == DeviceState::Disconnecting;
    device.active.as_ref().filter(|_| !down)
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
        Change::Store { .. } => None,
    }
}

/// The profiles that adapters can use differently because of a change.
fn touched(change: &Change, devices: &[Device]) -> Result<BTreeSet<String>> {
    let uuid = match change {
        Change::Update { profile, .. }
        | Change::Store { profile, .. }
        | Change::Activate { profile, .. } => Some(profile.uuid.clone()),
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
    /// Whether nobody read what was stored.
    unread: bool,
    /// Whether adapters can have got the change.
    brought_up: bool,
    /// Whether the change can still be carried out later.
    unanswered: bool,
    /// The profile that the change stored or used, and that nothing used before.
    revived: Option<String>,
    /// Whether NetworkManager does not use that one by itself any more, or nothing more can be done about it.
    kept_away: bool,
    /// Whether a request to use it was not answered, and can be carried out later or without being noticed.
    unseen: bool,
    /// The settings that it had when it first was stored once more as it is.
    as_it_was: Option<Settings>,
    /// The profiles that NetworkManager was kept from using by itself, by UUID.
    blocked: BTreeMap<String, String>,
    /// Whether the added profile was found on disk. It stays there then.
    on_disk: bool,
    /// The adapter that NetworkManager can use by itself because of the change.
    opened: Option<String>,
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
    /// Those of them for which it is asked for once more, if that becomes necessary.
    requested_twice: BTreeSet<String>,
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
        if let (Change::Update { settings, .. } | Change::Store { settings, .. }, Some(old)) =
            (change, &before.profile)
        {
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
            unread: record.settings.is_none(),
            // If a request to store something was not answered, adapters have not got anything.
            brought_up: record.brought_up,
            unanswered: record.unanswered,
            revived: revived(before, change, record),
            kept_away: false,
            unseen: record.brought_up && record.unanswered,
            as_it_was: None,
            blocked: BTreeMap::new(),
            on_disk: false,
            opened: opened(before, change, record),
            involved: before.involved(),
            idle: BTreeSet::new(),
            settings_right: true,
            secrets_stored: false,
            secrets_used: false,
            requested: BTreeSet::new(),
            requested_twice: BTreeSet::new(),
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

    /// Puts things back, for as long as it takes. The error says what is not as it was, and the texts say what
    /// cannot be compared with before.
    pub(super) async fn run(
        mut self,
        retry: Duration,
        give_up: Duration,
        progress: &mut impl FnMut(&str),
    ) -> (Result<(), String>, Vec<String>) {
        let problems = self.look_until_done(retry, give_up, progress).await;
        let notes = self.notes().await;
        (self.outcome(problems), notes)
    }

    /// Looks until there is nothing left to do, or no time. Returns what does not work then.
    async fn look_until_done(
        &mut self,
        retry: Duration,
        give_up: Duration,
        progress: &mut impl FnMut(&str),
    ) -> Vec<String> {
        let deadline = Instant::now().checked_add(give_up);
        let (mut clean, mut overtime) = (0, 0);
        loop {
            let look = self.look().await;
            let late = deadline.is_some_and(|deadline| Instant::now() >= deadline);
            let good = !look.found && look.problems.is_empty();
            clean = if good { clean + 1 } else { 0 };
            let wanted = match self.unanswered {
                true => LOOKS_AFTER_SILENCE,
                false => 1,
            };
            if (clean >= wanted || (good && late)) && !self.stops_waiting() {
                return Vec::new();
            }
            if late && !look.problems.is_empty() {
                let mut problems = look.problems;
                problems.extend(self.leave_all().await);
                return problems;
            }
            if late && overtime >= TRIES && !self.stops_waiting() {
                return vec!["it does not stay as it was".to_owned()];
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

    /// Does not wait any longer for a request to be carried out that was not answered. Returns whether there was one to
    /// use a profile. It can have been carried out without being seen, so the profile has to be kept away again.
    fn stops_waiting(&mut self) -> bool {
        let unseen = std::mem::take(&mut self.unseen);
        self.unanswered &= !unseen;
        self.kept_away &= !unseen;
        unseen
    }

    /// Says which profiles NetworkManager was kept from using by itself. Nothing shows whether it could before.
    async fn notes(&self) -> Vec<String> {
        // What cannot be read does not make it less likely.
        let profiles = self.manager.profiles().await.unwrap_or_default();
        let devices = self.manager.devices().await.unwrap_or_default();
        let mut blocked: Vec<_> = self.blocked.iter().collect();
        blocked.retain(|(uuid, _)| self.can_be_missed(uuid, &profiles, &devices));
        let note = |id| {
            format!(
                "NetworkManager does not use the profile {id:?} by itself until it is used on purpose, a cable is \
                 plugged in for it, or NetworkManager restarts"
            )
        };
        blocked.into_iter().map(|(_, id)| note(id)).collect()
    }

    /// Whether a profile that was kept from being used by itself would be otherwise.
    fn can_be_missed(&self, uuid: &str, profiles: &[Profile], devices: &[Device]) -> bool {
        let mut in_use = devices.iter().filter_map(used);
        if in_use.any(|active| active.uuid == uuid) {
            return false;
        }
        match profiles.iter().find(|profile| profile.uuid == uuid) {
            Some(profile) => profile.settings.autoconnect() && !profile.is_passing(),
            // It can be one that this user may not read.
            None => self.before.added.as_deref() != Some(uuid),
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
        let found = self.find_involved(&mut look).await;
        look.note(found);
        let settings = self.put_back_settings(&mut look).await;
        self.settings_right = settings.is_ok();
        look.note(settings);
        let tamed = self.tame_added(&mut look).await;
        look.note(tamed);
        // Adapters that used a profile come first. A profile that goes back to its adapter leaves the others by
        // itself.
        for interface in self.involved.clone() {
            let adapter = self.put_back_adapter(&interface, &mut look).await;
            look.note(adapter);
        }
        // Deleting a profile takes adapters down too, and lets NetworkManager use them again at once.
        for interface in self.idle.clone() {
            let closed = self.close(&interface, &mut look).await;
            look.note(closed);
        }
        // Only now, so that the adapter is not without any profile for longer than it has to be.
        let deleted = self.delete_added(&mut look).await;
        let gone = matches!(deleted, Ok(true));
        look.note(deleted.map(|_| ()));
        for interface in self.idle.clone() {
            let down = self.take_down(&interface, gone, &mut look).await;
            look.note(down);
        }
        if self.settings_right && !self.unseen {
            let kept = self.keep_away(&mut look).await;
            look.note(kept);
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
    async fn find_involved(&mut self, look: &mut Look) -> Result<()> {
        for device in self.manager.devices().await? {
            let uses_it = self.uses_the_change(&device).await;
            if matches!(uses_it, Ok(true)) {
                self.involved.insert(device.interface);
            }
            look.note(uses_it.map(|_| ()));
        }
        Ok(())
    }

    /// Whether an adapter uses a profile because of the change, and did not before.
    async fn uses_the_change(&self, device: &Device) -> Result<bool> {
        let Some(active) = &device.active else {
            return Ok(false);
        };
        let before = self.before.adapter(&device.interface);
        if before.is_some_and(|before| !before.did_not_use(&active.uuid)) {
            return Ok(false);
        }
        let opened = self.opened.as_ref() == Some(&device.interface);
        Ok(self.is_touched(&active.uuid) || opened && self.can_be_started(&active.uuid).await?)
    }

    /// Whether NetworkManager can start a profile by itself. Others make those that go away by themselves.
    async fn can_be_started(&self, uuid: &str) -> Result<bool> {
        match self.manager.profile(uuid).await {
            // It can be one that this user may not read.
            Err(Error::NoSuchProfile(_)) => Ok(true),
            profile => Ok(!profile?.is_passing()),
        }
    }

    /// Whether an adapter uses the profile that nothing used before.
    fn uses_revived(&self, device: &Device) -> bool {
        let mut active = device.active.iter();
        active.any(|active| Some(&active.uuid) == self.revived.as_ref())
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
            (false, true) => Storage::Disk,
            // Netplan would rewrite all of its files.
            (true, false) => {
                self.lose(format!("the profile {:?} is on disk now", old.id));
                Storage::Keep
            }
            _ => Storage::Keep,
        };
        let differs = !wanted.diff(&now.settings).is_empty();
        if !differs && !secrets && storage == Storage::Keep {
            self.compare_unread(old, &now);
            return Ok(());
        }
        if secrets {
            wanted.add_hidden(&before.secrets);
        }
        look.found = true;
        let revived = self.revived.as_ref() == Some(&old.uuid);
        let request = self
            .manager
            .request_update(&now, &wanted, storage, !revived);
        request.await?;
        if revived {
            self.kept_away = true;
            self.blocked.insert(old.uuid.clone(), old.id.clone());
        }
        let stored = self.manager.profile(&old.uuid).await?;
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
                if verified.is_err() {
                    // The next look has to find it.
                    self.keys.extend(wanted.changed_keys(&stored.settings));
                }
                verified
            }
        }
    }

    /// Nobody saw what else changed if the request to store something was not answered, such as settings that netplan
    /// lost.
    fn compare_unread(&mut self, old: &Profile, now: &Profile) {
        if self.unread
            && let Err(error) = verify_stored(&old.settings, now, &old.settings)
        {
            self.lose(error.chain());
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
    async fn close(&self, interface: &str, look: &mut Look) -> Result<()> {
        let adapter = self.before.adapter(interface);
        if adapter.is_none_or(|adapter| adapter.autoconnect) {
            return Ok(());
        }
        let device = self.device(interface).await?;
        let open = device.filter(|device| device.autoconnect);
        if let Some(device) = open
            && self.uses_the_change(&device).await?
        {
            look.found = true;
            self.manager.set_autoconnect(interface, false).await?;
        }
        Ok(())
    }

    /// Takes an adapter down that uses a profile because of the change, and had nothing to go back to. What
    /// NetworkManager started by itself in the meantime is left alone, unless the change let it do so.
    async fn take_down(&mut self, interface: &str, gone: bool, look: &mut Look) -> Result<()> {
        let Some(device) = self.device(interface).await? else {
            return Ok(());
        };
        let mut active = device.active.iter();
        // It is going down already, as its profile was deleted.
        let deleted = gone && active.any(|now| Some(&now.uuid) == self.before.added.as_ref());
        if deleted || !self.uses_the_change(&device).await? {
            return Ok(());
        }
        self.leave(&device, look).await.map(|_| ())
    }

    /// Takes an adapter down that uses a profile because of the change, and did not before. NetworkManager does
    /// not use the profile by itself then, but only using it can change that. Returns whether that can be all. If not,
    /// something else is in use by now.
    async fn leave(&mut self, device: &Device, look: &mut Look) -> Result<bool> {
        let interface = &device.interface;
        if self.is_futile(interface) {
            let id = device.active.as_ref().map(|active| active.id.as_str());
            let id = id.unwrap_or_default();
            self.lose(format!("{interface} keeps using {id:?}"));
            return Ok(true);
        }
        look.found = true;
        let down = self.stop_using(device).await;
        if down.as_ref().is_err_and(Error::is_unanswered) {
            // It can be carried out later.
            self.unanswered = true;
            self.requested_twice.insert(interface.clone());
        }
        let down = down?;
        if down && self.uses_revived(device) {
            self.kept_away = true;
            // This is what the request was about, unless NetworkManager used the profile by itself before.
            self.unseen &= self.stored || !self.before.targets.contains(interface);
        }
        self.count(interface);
        Ok(down)
    }

    /// Takes an adapter down, and with that keeps NetworkManager from using the profile by itself. Not if it uses
    /// something else by now, which can be what it used before.
    async fn stop_using(&mut self, device: &Device) -> Result<bool> {
        let down = self.manager.stop_using(device).await;
        let can_be_down = match &down {
            Ok(down) => *down,
            Err(error) => error.is_unanswered(),
        };
        if let Some(active) = device.active.as_ref().filter(|_| can_be_down) {
            self.blocked.insert(active.uuid.clone(), active.id.clone());
        }
        down
    }

    /// Keeps NetworkManager from using the undone profile by itself, if no disconnect did. That could be later, when
    /// nobody looks any more.
    async fn keep_away(&mut self, look: &mut Look) -> Result<()> {
        let revived = self.revived.as_ref();
        let Some(uuid) = revived.filter(|_| !self.kept_away && !self.on_disk) else {
            return Ok(());
        };
        let profile = match self.manager.profile(uuid).await {
            Err(Error::NoSuchProfile(_)) => return Ok(()),
            profile => profile?,
        };
        if !profile.settings.autoconnect() || profile.is_passing() {
            return Ok(());
        }
        look.found = true;
        match self.store_once_more(&profile).await {
            // Adapters can go back without the right to change profiles.
            Err(error @ Error::Denied { .. }) => {
                let id = &profile.id;
                self.blocked.remove(&profile.uuid);
                self.lose(format!(
                    "the profile {id:?} can be used by itself later: {error}"
                ));
            }
            stored => stored?,
        }
        self.kept_away = true;
        Ok(())
    }

    /// Stores a profile as it is, so that NetworkManager does not use it by itself. On disk, it can lose settings with
    /// that.
    async fn store_once_more(&mut self, profile: &Profile) -> Result<()> {
        let settings = &profile.settings;
        let request = self
            .manager
            .request_update(profile, settings, Storage::Keep, false)
            .await;
        // Otherwise, it can be carried out, also if it was not answered.
        if !request.as_ref().is_err_and(Error::is_refusal) {
            self.as_it_was.get_or_insert_with(|| settings.clone());
        }
        request?;
        let Profile { uuid, id, .. } = profile;
        self.blocked.insert(uuid.clone(), id.clone());
        let stored = self.manager.profile(uuid).await?;
        let as_it_was = self.as_it_was.as_ref().unwrap_or(settings);
        if let Err(error) = verify_stored(as_it_was, &stored, as_it_was) {
            self.lose(error.chain());
        }
        Ok(())
    }

    /// Takes all adapters down that use a profile because of the change, as they cannot go back to what they used.
    /// Returns what does not work.
    async fn leave_all(&mut self) -> Vec<String> {
        let mut look = Look::default();
        for interface in self.involved.clone() {
            let left = self.leave_at_last(&interface).await;
            look.note(left);
            let usable = self.put_back_autoconnect(&interface).await;
            look.note(usable.map(|_| ()));
        }
        if self.stops_waiting() {
            let kept = self.keep_away(&mut look).await;
            look.note(kept);
        }
        look.problems
    }

    async fn leave_at_last(&mut self, interface: &str) -> Result<()> {
        for _ in 0..TRIES {
            match self.device(interface).await? {
                Some(device) if self.uses_the_change(&device).await? => {
                    if self.stop_using(&device).await? {
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    /// Lets NetworkManager use an adapter by itself if it could before, and only then. Returns whether that was
    /// not so.
    async fn put_back_autoconnect(&self, interface: &str) -> Result<bool> {
        // Adapters that came later can be used by themselves, or NetworkManager would not have done so.
        let adapter = self.before.adapter(interface);
        let on = adapter.is_none_or(|adapter| adapter.autoconnect);
        let device = self.device(interface).await?;
        let differs = device.is_some_and(|device| device.autoconnect != on);
        if differs {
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
        if let Some(device) = now
            && !self.leave_for(adapter, active, &device, look).await?
        {
            let now = self.device(interface).await?;
            let mut used = now.iter().filter_map(used);
            if used.any(|now| now.uuid == active.uuid) {
                return Ok(());
            }
        }
        if active.up {
            look.found = true;
            let used = self.manager.activate(&profile, Some(interface)).await;
            if used.is_err() {
                self.failed.insert(interface.clone());
            }
            used?;
        } else if self.requested.insert(interface.clone()) || self.requested_twice.remove(interface)
        {
            look.found = true;
            let request = self.manager.request_activation(&profile, Some(interface));
            if let Err(error) = request.await {
                self.lose(error.chain());
            }
        }
        self.secrets_used |= self.is_changed(&active.uuid);
        Ok(())
    }

    /// Takes an adapter down before it goes back, if it uses a profile that NetworkManager could go back to. Returns
    /// `false` if something else is in use by now.
    async fn leave_for(
        &mut self,
        adapter: &AdapterBefore,
        active: &ActiveProfile,
        now: &Device,
        look: &mut Look,
    ) -> Result<bool> {
        if !self.uses_the_change(now).await? {
            return Ok(true);
        }
        // If the old profile does not come up, NetworkManager must not go back to the one that is to be undone.
        if !active.up || self.failed.contains(&adapter.interface) {
            return self.leave(now, look).await;
        }
        // Nor must it do so later, when nobody looks any more. But an added profile is deleted.
        if self.before.added.is_none() && self.uses_revived(now) {
            match self.leave(now, look).await {
                Ok(left) => return Ok(left),
                // It can go back nevertheless.
                Err(error) => look.problems.push(error.chain()),
            }
        }
        Ok(true)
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

    /// The added profile, if it is there.
    async fn find_added(&self) -> Result<Option<Profile>> {
        // If it was refused, a profile with this UUID is somebody else's.
        let Some(added) = self.before.added.as_ref().filter(|_| self.stored) else {
            return Ok(None);
        };
        match self.manager.profile(added).await {
            Err(Error::NoSuchProfile(_)) => Ok(None),
            profile => profile.map(Some),
        }
    }

    /// Keeps NetworkManager from using the added profile by itself if it got to disk, also after a restart. It is
    /// not deleted there, as netplan would rewrite all of its files.
    async fn tame_added(&mut self, look: &mut Look) -> Result<()> {
        let added = self.find_added().await?;
        // One that is in memory again can hide the one on disk.
        let Some(profile) = added.filter(|profile| !profile.in_memory || self.on_disk) else {
            return Ok(());
        };
        self.on_disk = true;
        let what = format!("the new profile {:?} is on disk now", profile.id);
        let then = "and can be deleted with 'profiles delete'";
        if profile.settings.autoconnect() {
            if self.is_futile(TAMED) {
                self.lose(format!("{what}, can be used by itself, {then}"));
                return Ok(());
            }
            look.found = true;
            if let Err(error) = self.forbid_autoconnect(&profile).await {
                let error = error.chain();
                let problem = format!("{what}, and can be used by itself: {error}");
                look.problems.push(problem);
                return Ok(());
            }
            self.count(TAMED);
        }
        self.lose(format!("{what} with connection.autoconnect=no, {then}"));
        Ok(())
    }

    async fn forbid_autoconnect(&self, profile: &Profile) -> Result<()> {
        let mut settings = profile.settings.clone();
        settings.set("connection.autoconnect", "no")?;
        let request = self
            .manager
            .request_update(profile, &settings, Storage::Keep, false);
        request.await
    }

    /// Deletes the added profile if it only is in memory. Returns whether it is gone.
    async fn delete_added(&mut self, look: &mut Look) -> Result<bool> {
        if self.unanswered && !self.on_disk {
            self.hold_in_memory().await?;
        }
        let Some(profile) = self.find_added().await? else {
            return Ok(true);
        };
        if profile.in_memory && !self.on_disk {
            look.found = true;
            self.manager.delete(&profile).await?;
            return Ok(true);
        }
        // If it got there just now, that is for the next look.
        look.found |= !self.on_disk;
        Ok(false)
    }

    /// Changes the version of the added profile. NetworkManager then refuses a request to move it to disk that was
    /// not answered and can still be on its way.
    async fn hold_in_memory(&self) -> Result<()> {
        let added = self.find_added().await?;
        let Some(profile) = added.filter(|profile| profile.in_memory) else {
            return Ok(());
        };
        let settings = &profile.settings;
        let request = self
            .manager
            .request_update(&profile, settings, Storage::Keep, false);
        request.await
    }
}
