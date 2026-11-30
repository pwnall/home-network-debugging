//! Commands that change something.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, bail};
use host_network::effect::{Expectation, Radio};
use host_network::kernel::Kernel;
use host_network::layout::{Plan, Port, WifiNetwork};
use host_network::manager::{ActiveProfile, Device, DeviceState, Profile, Storage};
use host_network::snapshot::SnapshotDiff;
use host_network::{Change, Error, Manager, Settings, Snapshot};

use super::output::date_and_time;
use super::session::{
    CHANGE, Made, RESTORE, Session, Wanted, in_session, newest_file, read_snapshot,
    state_directory, write_private,
};
use super::{Command, Context, ProfilesCommand, UNWATCHED, WifiCommand, print};

pub async fn run(context: &Context, command: Command) -> Result<ExitCode> {
    let manager = Manager::connect().await?;
    match command {
        Command::Apply { roles, change } => {
            in_session(context, &manager, &change, CHANGE, async |session| {
                apply(session, &roles).await
            })
            .await
        }
        Command::Set {
            profile,
            settings,
            temporary,
            change,
        } => {
            in_session(context, &manager, &change, CHANGE, async |session| {
                let profile = find(context, &manager, &profile).await?;
                if temporary {
                    set_temporarily(session, &profile, &settings).await
                } else {
                    set(session, profile, &settings).await
                }
            })
            .await
        }
        Command::Use {
            profile,
            interface,
            change,
        } => {
            in_session(context, &manager, &change, CHANGE, async |session| {
                use_profile(session, &profile, interface.as_deref()).await
            })
            .await
        }
        Command::Disconnect { adapter, change } => {
            in_session(context, &manager, &change, CHANGE, async |session| {
                disconnect(session, &adapter).await
            })
            .await
        }
        Command::Wifi(WifiCommand::Use { network, change }) => {
            in_session(context, &manager, &change, CHANGE, async |session| {
                use_network(session, &network).await
            })
            .await
        }
        Command::Profiles(ProfilesCommand::Restore { file, last, change }) => {
            in_session(context, &manager, &change, RESTORE, async |session| {
                let file = match file {
                    Some(file) => file,
                    None if last => newest_file(&state_directory()?)?,
                    None => bail!("there is no file to restore"),
                };
                restore(session, &file, last).await
            })
            .await
        }
        Command::Wifi(WifiCommand::On) => {
            in_session(context, &manager, &UNWATCHED, CHANGE, async |session| {
                turn_wifi(session, true).await;
                Ok(())
            })
            .await
        }
        Command::Wifi(WifiCommand::Off { yes }) => {
            if !yes {
                bail!("this can cut this computer off. Add --yes to do it");
            }
            in_session(context, &manager, &UNWATCHED, CHANGE, async |session| {
                turn_wifi(session, false).await;
                Ok(())
            })
            .await
        }
        Command::Profiles(ProfilesCommand::Delete { profile, yes }) => {
            in_session(context, &manager, &UNWATCHED, CHANGE, async |session| {
                delete(session, &profile, yes).await
            })
            .await
        }
        Command::Profiles(command) => profiles(context, &manager, command).await,
        other => bail!("{other:?} changes nothing"),
    }
}

/// Finds a profile by the role that it is used for, by its own name, or by the adapter that uses it.
async fn find(context: &Context, manager: &Manager, name: &str) -> Result<Profile> {
    // Profiles that were made for a role have its name, and can be for another adapter by now.
    let mut ports = context.layout.ports.iter();
    if let Some(port) = ports.find(|port| port.role == name) {
        let device = manager.device(&port.interface).await?;
        return used_by(manager, device).await;
    }
    let error = match manager.profile(name).await {
        Err(error @ Error::NoSuchProfile(_)) => error,
        found => return Ok(found?),
    };
    match manager.device(name).await {
        Err(Error::NoSuchAdapter(_)) => bail!(error),
        device => used_by(manager, device?).await,
    }
}

/// Finds a profile by its own name or UUID. If the name also is a role, the profile has to be for the role's
/// adapter, as it is not clear what is meant otherwise.
async fn find_named(context: &Context, manager: &Manager, name: &str) -> Result<Profile> {
    let profile = manager.profile(name).await?;
    let mut ports = context.layout.ports.iter();
    let Some(port) = ports.find(|port| port.role == name) else {
        return Ok(profile);
    };
    match profile.settings.interface() {
        Some(other) if other != port.interface => bail!(
            "the profile {name:?} is for {other}, but {name} is the role of {}. Use the UUID, {}",
            port.interface,
            profile.uuid
        ),
        _ => Ok(profile),
    }
}

async fn used_by(manager: &Manager, device: Device) -> Result<Profile> {
    match device.active {
        Some(active) => Ok(manager.profile(&active.uuid).await?),
        None => bail!("{} does not use a profile", device.interface),
    }
}

async fn apply(session: &mut Session<'_>, roles: &[String]) -> Result<()> {
    let context = session.context;
    let mut ports = Vec::new();
    for role in roles {
        match context.layout.port(role) {
            Some(port) => ports.push(port),
            None => bail!("the configuration file has no {role:?}"),
        }
    }
    if roles.is_empty() {
        ports.extend(&context.layout.ports);
    }
    if ports.is_empty() {
        session.note("The configuration file has no adapters to set up.");
    }
    for port in ports {
        match apply_port(session, port).await {
            Ok(Made::End) => break,
            Ok(_) => {}
            Err(error) => {
                let error = super::session::chain(&error);
                session.problem(format!("{}: {error}.", port.role));
            }
        }
    }
    Ok(())
}

async fn apply_port(session: &mut Session<'_>, port: &Port) -> Result<Made> {
    let present = Present::read(session.manager, port).await?;
    let plan = present.plan(port)?;
    if let Plan::Nothing | Plan::Apply { .. } = plan
        && let Some(rival) = present.rival(port)
    {
        session.note(format!(
            "{}: the profile {:?} has a higher priority, so it is used after a restart.",
            port.role, rival.id
        ));
    }
    let link = present.has_link();
    match Step::of(port, plan, link)? {
        Step::Nothing => {
            session.note(format!("{} is as it should be.", port.role));
            Ok(Made::Yes)
        }
        Step::Impossible(why) => {
            session.problem(format!("{}: {why}.", port.role));
            Ok(Made::No)
        }
        Step::Make(wanted) => {
            let made = session.make(wanted).await?;
            if made == Made::Yes && !link {
                let (role, interface) = (&port.role, &port.interface);
                session.problem(format!(
                    "{role}: {interface} has no link. Its profile is used when there is a cable."
                ));
            }
            Ok(made)
        }
    }
}

/// What there is of a port.
struct Present {
    device: Option<Device>,
    profiles: Vec<Profile>,
    /// The settings that the adapter has, if it is in use.
    applied: Option<Settings>,
    /// What the kernel has that a port must not have, or the other way around.
    wrong: Vec<String>,
}

impl Present {
    async fn read(manager: &Manager, port: &Port) -> Result<Self> {
        let devices = manager.devices().await?.into_iter();
        let mut devices = devices.filter(|device| device.interface == port.interface);
        let mut present = Self {
            device: devices.next(),
            profiles: manager.profiles().await?,
            applied: None,
            wrong: Vec::new(),
        };
        if present.active().is_some() {
            present.applied = Some(manager.applied(&port.interface).await?.0);
            present.wrong = wrong(port).await?;
        }
        Ok(present)
    }

    fn plan(&self, port: &Port) -> Result<Plan> {
        let (device, applied) = (self.device.as_ref(), self.applied.as_ref());
        Ok(port.plan(device, &self.profiles, applied, &self.wrong)?)
    }

    fn active(&self) -> Option<&ActiveProfile> {
        self.device.as_ref()?.active.as_ref()
    }

    fn has_link(&self) -> bool {
        let device = self.device.as_ref();
        device.is_some_and(|device| device.state != DeviceState::Unavailable)
    }

    /// A profile that NetworkManager prefers to the one that the port uses.
    fn rival(&self, port: &Port) -> Option<&Profile> {
        let active = self.active()?;
        let mut profiles = self.profiles.iter();
        let right = profiles.find(|profile| profile.uuid == active.uuid)?;
        port.rival(self.device.as_ref()?, right, &self.profiles)
    }
}

async fn wrong(port: &Port) -> Result<Vec<String>> {
    let kernel = Kernel::open()?;
    let adapter = match kernel.adapter(&port.interface).await {
        // Then there is nothing to say about it.
        Err(Error::NoSuchAdapter(_)) => return Ok(Vec::new()),
        adapter => adapter?,
    };
    let routes = kernel.routes().await?;
    Ok(Expectation::port(port)?.missing(Some(&adapter), &routes, &Radio::default()))
}

/// What to do for a port.
enum Step {
    Nothing,
    Impossible(String),
    Make(Wanted),
}

impl Step {
    /// Without a link, profiles can only be stored.
    fn of(port: &Port, plan: Plan, link: bool) -> Result<Self> {
        let interface = &port.interface;
        let activate_on = link.then(|| interface.clone());
        let mut what = format!("set up {} ({interface})", port.role);
        let mut expectation = None;
        let change = match plan {
            Plan::Nothing => return Ok(Self::Nothing),
            Plan::NoAdapter => {
                let why = format!("there is no adapter {interface}");
                return Ok(Self::Impossible(why));
            }
            Plan::Unmanaged => {
                let why = format!("NetworkManager does not manage {interface}");
                return Ok(Self::Impossible(why));
            }
            Plan::Unreadable { profile } => {
                let why = format!("{interface} uses the profile {profile:?}, which cannot be read");
                return Ok(Self::Impossible(why));
            }
            Plan::Apply { .. } if !link => {
                let why = format!("{interface} has no link, so check its cable");
                return Ok(Self::Impossible(why));
            }
            Plan::Update {
                profile,
                settings,
                in_use,
                ..
            } => {
                if profile.in_memory {
                    what = format!("{what}, and store its profile on disk");
                }
                Change::Update {
                    profile,
                    settings,
                    storage: Storage::Disk,
                    activate_on: activate_on.filter(|_| !in_use),
                }
            }
            Plan::Apply {
                profile, reasons, ..
            } => {
                if !reasons.is_empty() {
                    what = format!("{what}, as {}", reasons.join(", "));
                    expectation = Some(Expectation::port(port)?);
                }
                Change::Activate {
                    profile,
                    interface: interface.clone(),
                }
            }
            Plan::Add(settings) => Change::Add {
                settings,
                storage: Storage::Disk,
                activate_on,
            },
        };
        let mut wanted = Wanted::new(what, change);
        wanted.expectation = expectation;
        Ok(Self::Make(wanted))
    }
}

async fn set(session: &mut Session<'_>, profile: Profile, assignments: &[String]) -> Result<()> {
    let mut settings = profile.settings.clone();
    assign(&mut settings, assignments)?;
    let same = profile.settings.diff(&settings).is_empty();
    if same {
        session.note(format!("{:?} has these settings already.", profile.id));
    }
    let id = &profile.id;
    let what = match (same, profile.storage()) {
        (true, _) if !profile.is_not_stored() => return Ok(()),
        (true, _) => format!("store {id:?} on disk, so that it outlives a restart"),
        (false, Storage::Disk) => {
            format!("change {id:?}, and store it on disk, so that the change outlives a restart")
        }
        (false, _) => format!("change {id:?}"),
    };
    let storage = profile.storage();
    let profile = Box::new(profile);
    let change = match same {
        true => Change::Store {
            profile,
            settings,
            storage,
        },
        false => Change::Update {
            profile,
            settings,
            storage,
            activate_on: None,
        },
    };
    session.make(Wanted::new(what, change)).await?;
    Ok(())
}

fn assign(settings: &mut Settings, assignments: &[String]) -> Result<()> {
    for assignment in assignments {
        let Some((name, value)) = assignment.split_once('=') else {
            bail!("{assignment:?} is not of the form NAME=VALUE");
        };
        settings.set(name.trim(), value)?;
    }
    Ok(())
}

async fn set_temporarily(
    session: &mut Session<'_>,
    profile: &Profile,
    assignments: &[String],
) -> Result<()> {
    let devices = session.manager.devices().await?;
    let device = devices.into_iter().find(|device| {
        let active = device.active.as_ref();
        active.is_some_and(|active| active.uuid == profile.uuid)
    });
    let Some(device) = device else {
        bail!("no adapter uses {:?}", profile.id);
    };
    let interface = device.interface;
    let (before, version) = session.manager.applied(&interface).await?;
    let mut settings = before.clone();
    assign(&mut settings, assignments)?;
    if settings.has_secrets() {
        bail!("a secret cannot be changed with --temporary");
    }
    let diffs = before.diff(&settings);
    if diffs.is_empty() {
        session.note(format!("{interface} has these settings already."));
        return Ok(());
    }
    let what = format!("change {interface} until its profile is used again");
    let change = Change::Reapply {
        interface,
        settings,
        version,
    };
    let mut wanted = Wanted::new(what, change);
    wanted.diffs = diffs;
    session.make(wanted).await?;
    Ok(())
}

async fn use_profile(
    session: &mut Session<'_>,
    profile: &str,
    interface: Option<&str>,
) -> Result<()> {
    let profile = find_named(session.context, session.manager, profile).await?;
    let interface = interface.map(|name| session.context.interface(name));
    let interface = match interface.as_deref().or(profile.settings.interface()) {
        Some(interface) => interface.to_owned(),
        None => bail!(
            "{:?} is not for one adapter, so --interface has to name it",
            profile.id
        ),
    };
    let what = format!("use {:?} on {interface}", profile.id);
    let profile = Box::new(profile);
    let change = Change::Activate { profile, interface };
    session.make(Wanted::new(what, change)).await?;
    Ok(())
}

async fn disconnect(session: &mut Session<'_>, adapter: &str) -> Result<()> {
    let interface = session.context.interface(adapter);
    let device = session.manager.device(&interface).await?;
    if device.active.is_none() {
        session.note(format!("{interface} is down already."));
        return Ok(());
    }
    let what = format!("take {interface} down");
    let change = Change::Disconnect {
        interface,
        autoconnect: false,
    };
    session.make(Wanted::new(what, change)).await?;
    Ok(())
}

async fn use_network(session: &mut Session<'_>, name: &str) -> Result<()> {
    let Some(network) = session.context.layout.network(name) else {
        bail!("the configuration file has no WiFi network {name:?}");
    };
    let devices = session.manager.devices().await?;
    let radios = devices.iter().filter(|device| device.kind == "wifi");
    // Another one would be a second connection.
    let Some(device) = radios.min_by_key(|device| device.active.is_none()) else {
        bail!("this computer has no WiFi");
    };
    let interface = device.interface.clone();
    let profiles = session.manager.profiles().await?;
    let up = device.active.as_ref().filter(|active| active.up);
    let is_up = |profile: &Profile| up.is_some_and(|active| active.uuid == profile.uuid);
    let known = profiles
        .into_iter()
        .filter(|profile| profile.settings.ssid().as_deref() == Some(network.ssid.as_bytes()))
        .filter(|profile| {
            let wanted = profile.settings.interface();
            wanted.is_none_or(|wanted| wanted == interface)
        })
        // There can be several, and only one of them may have the right password.
        .max_by_key(|profile| (is_up(profile), profile.preference()));
    let in_use = known.as_ref().is_some_and(is_up);
    if in_use {
        session.note(format!("{} is in use already.", network.role));
    }
    let wanted = match known {
        Some(profile) => known_network(&network.role, profile, interface, in_use)?,
        None => Some(new_network(network, interface)?),
    };
    if let Some(wanted) = wanted {
        session.make(wanted).await?;
    }
    Ok(())
}

/// Uses a WiFi network that there is a profile for, also after a restart. If it is in use, it is not interrupted.
fn known_network(
    role: &str,
    profile: Profile,
    interface: String,
    in_use: bool,
) -> Result<Option<Wanted>> {
    let whose = match in_use {
        true => format!("the profile of the network {role}"),
        false => "its profile".to_owned(),
    };
    let mut steps = Vec::new();
    if !in_use {
        steps.push(format!("use the network {role} on {interface}"));
    }
    if profile.is_not_stored() {
        steps.push(format!("store {whose} on disk"));
    }
    let mut settings = profile.settings.clone();
    // A change that was undone can have left it so.
    if !settings.autoconnect() && !profile.is_passing() {
        settings.set("connection.autoconnect", "")?;
        steps.push(format!("let NetworkManager use {whose} by itself"));
    }
    let as_it_is = settings == profile.settings && !profile.is_not_stored();
    let storage = profile.storage();
    let profile = Box::new(profile);
    let change = match (in_use, as_it_is) {
        (true, true) => return Ok(None),
        (true, false) => Change::Store {
            profile,
            settings,
            storage,
        },
        (false, true) => Change::Activate { profile, interface },
        (false, false) => Change::Update {
            profile,
            settings,
            storage,
            activate_on: Some(interface),
        },
    };
    Ok(Some(Wanted::new(steps.join(", and "), change)))
}

/// Uses a WiFi network that there is no profile for.
fn new_network(network: &WifiNetwork, interface: String) -> Result<Wanted> {
    let WifiNetwork {
        role,
        ssid,
        password,
    } = network;
    let what = format!("use the network {role} on {interface}");
    let change = Change::Add {
        settings: Settings::wifi(role, ssid, password)?,
        storage: Storage::Disk,
        activate_on: Some(interface),
    };
    let mut wanted = Wanted::new(what, change);
    // All of it is new.
    wanted.diffs.clear();
    Ok(wanted)
}

async fn profiles(
    context: &Context,
    manager: &Manager,
    command: ProfilesCommand,
) -> Result<ExitCode> {
    match command {
        ProfilesCommand::List => {
            let devices = manager.devices().await?;
            print::profiles(&manager.profiles().await?, &devices, context.json)?;
        }
        ProfilesCommand::Show { profile } => {
            print::profile(&find(context, manager, &profile).await?, context.json)?;
        }
        ProfilesCommand::Save { file } => {
            write_private(&file, &Snapshot::take(manager).await?)?;
            print::done(context.json, &format!("Saved to {}.", file.display()))?;
        }
        ProfilesCommand::Diff { before, after } => {
            let before = read_snapshot(&before)?;
            let after = match after {
                Some(after) => read_snapshot(&after)?,
                None => Snapshot::take(manager).await?,
            };
            print::snapshot_diffs(&before.diff(&after), context.json)?;
        }
        other => bail!("{other:?} is not for here"),
    }
    Ok(ExitCode::SUCCESS)
}

async fn turn_wifi(session: &mut Session<'_>, on: bool) {
    let word = if on { "on" } else { "off" };
    let result = session.manager.set_wifi_enabled(on).await;
    let done = result.is_ok();
    session.add_unwatched(&format!("turn WiFi {word}"), result, done);
    if done {
        session.note(format!("WiFi is {word}."));
    }
}

async fn delete(session: &mut Session<'_>, name: &str, yes: bool) -> Result<()> {
    let manager = session.manager;
    let profile = find_named(session.context, manager, name).await?;
    ensure_not_another(session, &profile, name).await?;
    if !yes {
        let netplan = netplan_warning(&profile);
        bail!("this deletes {:?}{netplan}. Add --yes to do it", profile.id);
    }
    // A guard may be watching it.
    session.lock()?;
    session.remember(None).await?;
    let result = manager.delete(&profile).await;
    let done = result.is_ok();
    // It can be gone even if that was not answered.
    let gone = done || manager.profile(&profile.uuid).await.is_err();
    session.add_unwatched(&format!("delete {:?}", profile.id), result, gone);
    if done {
        session.note(format!("{:?} is deleted.", profile.id));
    }
    Ok(())
}

/// What netplan can do when a profile is deleted.
fn netplan_warning(profile: &Profile) -> String {
    let hidden = match (profile.uses_netplan(), profile.can_hide_another()) {
        (true, _) => "",
        (_, true) => ". It can hide another version on disk, which is deleted too",
        _ => return String::new(),
    };
    format!(
        "{hidden}. Netplan rewrites all files in /etc/netplan then: comments get lost, and files go away whose \
         contents other files have too"
    )
}

/// Fails if a name is that of a profile and the role of an adapter that uses another one.
async fn ensure_not_another(session: &Session<'_>, profile: &Profile, name: &str) -> Result<()> {
    let mut ports = session.context.layout.ports.iter();
    let Some(port) = ports.find(|port| port.role == name) else {
        return Ok(());
    };
    let device = match session.manager.device(&port.interface).await {
        Err(Error::NoSuchAdapter(_)) => return Ok(()),
        device => device?,
    };
    match device.active {
        Some(active) if active.uuid != profile.uuid => bail!(
            "{name} is the role of {}, which uses {:?}, and the name of another profile. Use the UUID, {}",
            port.interface,
            active.id,
            profile.uuid
        ),
        _ => Ok(()),
    }
}

/// Goes back to the profiles in a file. `last` is whether it is that of the last command.
async fn restore(session: &mut Session<'_>, file: &Path, last: bool) -> Result<()> {
    let snapshot = read_snapshot(file)?;
    let taken = date_and_time(snapshot.taken);
    session.note(format!("{} has the profiles of {taken}.", file.display()));
    // Commands after another one can have changed more.
    let passwords = match last && snapshot.secrets_of.is_some() {
        true => "",
        false => " Passwords were not compared.",
    };
    if session.args.dry_run {
        return plan_restore(session, &snapshot, passwords).await;
    }
    // One change can make others unnecessary. Each of them is tried once, in case it does not stick.
    let mut tried = BTreeSet::new();
    loop {
        let (changes, _) = snapshot.plan(session.manager).await?;
        let mut changes = changes.into_iter();
        let next = changes.find(|change| !tried.contains(&identity(change)));
        let Some(change) = next else {
            break;
        };
        tried.insert(identity(&change));
        let wanted = Wanted::new(describe(&change), change);
        if session.make(wanted).await? == Made::End {
            break;
        }
    }
    let (left, problems) = snapshot.plan(session.manager).await?;
    for problem in &problems {
        session.problem(format!("Not restored: {problem}."));
    }
    for change in &left {
        session.problem(format!("Still to do: {}.", describe(change)));
    }
    if left.is_empty() && problems.is_empty() {
        conclude(session, &snapshot, passwords).await?;
    }
    Ok(())
}

/// Says what going back to a snapshot would change.
async fn plan_restore(
    session: &mut Session<'_>,
    snapshot: &Snapshot,
    passwords: &str,
) -> Result<()> {
    let (changes, problems) = snapshot.plan(session.manager).await?;
    if changes.is_empty() && problems.is_empty() {
        session.note(format!("There is nothing to change.{passwords}"));
    }
    for change in changes {
        session.make(Wanted::new(describe(&change), change)).await?;
    }
    for problem in problems {
        session.problem(format!("Cannot be restored: {problem}."));
    }
    Ok(())
}

/// Says that all is as it was, if that is so.
async fn conclude(session: &mut Session<'_>, snapshot: &Snapshot, passwords: &str) -> Result<()> {
    let now = Snapshot::take(session.manager).await?;
    let (mut later, mut others) = (Vec::new(), Vec::new());
    for diff in snapshot.diff(&now) {
        match diff {
            SnapshotDiff::Added { profile } => later.push(format!("{profile:?}")),
            diff => others.push(print::snapshot_diff(&diff).join(" ")),
        }
    }
    for other in &others {
        session.problem(format!("Not restored: {other}."));
    }
    if !others.is_empty() {
        return Ok(());
    }
    session.note(match later.is_empty() {
        true => format!("The profiles are as they were.{passwords}"),
        false => format!(
            "These profiles came later, and are still there: {}. Everything else is as it was.{passwords}",
            later.join(", ")
        ),
    });
    Ok(())
}

/// What tells a change from others. Several profiles can have the same name.
fn identity(change: &Change) -> String {
    let uuid = match change {
        Change::Update { profile, .. }
        | Change::Store { profile, .. }
        | Change::Activate { profile, .. } => Some(&*profile.uuid),
        Change::Add { settings, .. } => settings.uuid(),
        Change::Reapply { .. } | Change::Disconnect { .. } => None,
    };
    format!("{} {}", describe(change), uuid.unwrap_or_default())
}

fn describe(change: &Change) -> String {
    let on = |interface: &Option<String>| match interface {
        Some(interface) => format!(" and use it on {interface}"),
        None => String::new(),
    };
    let store = |profile: &Profile, settings: &Settings, storage: &Storage| {
        let same = profile.settings.diff(settings).is_empty();
        match storage {
            Storage::Disk if same => format!("store {:?} on disk", profile.id),
            Storage::Memory if same => format!("keep {:?} only in memory", profile.id),
            _ => format!("change {:?}", profile.id),
        }
    };
    match change {
        Change::Update {
            profile,
            settings,
            storage,
            activate_on,
        } => format!("{}{}", store(profile, settings, storage), on(activate_on)),
        Change::Store {
            profile,
            settings,
            storage,
        } => store(profile, settings, storage),
        Change::Add {
            settings,
            activate_on,
            ..
        } => {
            let id = settings.id().unwrap_or_default();
            format!("add {id:?}{}", on(activate_on))
        }
        Change::Activate { profile, interface } => format!("use {:?} on {interface}", profile.id),
        Change::Reapply { interface, .. } => format!("change {interface}"),
        Change::Disconnect {
            interface,
            autoconnect,
        } => {
            let then = match autoconnect {
                true => ", and let NetworkManager use it by itself",
                false => ", and keep NetworkManager from using it by itself",
            };
            format!("take {interface} down{then}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignments_are_parsed() {
        let mut settings = Settings::new();
        let assignments = [
            "ipv4.method=manual",
            "ipv4.addresses= 192.0.2.2/24 ",
            "wifi.ssid=a=b ",
        ];
        assign(&mut settings, &assignments.map(str::to_owned)).unwrap();
        assert_eq!(settings.get("wifi.ssid").unwrap().unwrap(), "a=b ");
        assert_eq!(settings.addresses().len(), 1);
        for wrong in ["ipv4.method", "ipv4.method=static", "nonsense=1"] {
            assert!(
                assign(&mut settings, &[wrong.to_owned()]).is_err(),
                "{wrong}"
            );
        }
    }
}
