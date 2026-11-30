//! Commands that change something.

use std::cell::Cell;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use host_network::kernel::{Kernel, Scope};
use host_network::layout::Plan;
use host_network::manager::{Profile, Storage};
use host_network::profile::PropertyDiff;
use host_network::wifi::Wifi;
use host_network::{Change, Error, Guard, Guarded, Manager, Settings, Snapshot};

use super::commands::{connection_checks, stop_signal};
use super::{ChangeArgs, Command, Context, ProfilesCommand, WifiCommand, print};

/// How many files with earlier profiles are kept.
const KEPT: usize = 20;

pub async fn run(context: &Context, command: Command) -> Result<ExitCode> {
    let manager = Manager::connect().await?;
    match command {
        Command::Apply { roles, change } => return apply(context, &manager, &roles, &change).await,
        Command::Set {
            profile,
            settings,
            temporary,
            change,
        } => {
            return set(context, &manager, &profile, &settings, temporary, &change).await;
        }
        Command::Use {
            profile,
            interface,
            change,
        } => {
            let profile = manager.profile(&profile).await?;
            let interface = interface.map(|name| context.interface(&name));
            let interface = match interface.as_deref().or(profile.settings.interface()) {
                Some(interface) => interface.to_owned(),
                None => bail!(
                    "{:?} is not for one adapter, so --interface has to name it",
                    profile.id
                ),
            };
            let what = format!("use {:?} on {interface}", profile.id);
            let profile = Box::new(profile);
            let wanted = Change::Activate { profile, interface };
            return make(context, &manager, &what, &wanted, &[], &change).await;
        }
        Command::Disconnect { adapter, change } => {
            let interface = context.interface(&adapter);
            let what = format!("take {interface} down");
            manager.device(&interface).await?;
            let wanted = Change::Disconnect { interface };
            return make(context, &manager, &what, &wanted, &[], &change).await;
        }
        Command::Wifi(WifiCommand::Use { network, change }) => {
            return use_network(context, &manager, &network, &change).await;
        }
        Command::Wifi(WifiCommand::On) => {
            manager.set_wifi_enabled(true).await?;
            print::done(context.json, "WiFi is on.")?;
        }
        Command::Wifi(WifiCommand::Off { yes }) => {
            if !yes {
                bail!("this can cut this computer off. Add --yes to do it");
            }
            manager.set_wifi_enabled(false).await?;
            print::done(context.json, "WiFi is off.")?;
        }
        Command::Profiles(command) => return profiles(context, &manager, command).await,
        other => bail!("{other:?} changes nothing"),
    }
    Ok(ExitCode::SUCCESS)
}

/// Finds a profile by its name, or by the adapter or role that uses it.
async fn find(context: &Context, manager: &Manager, name: &str) -> Result<Profile> {
    let error = match manager.profile(name).await {
        Err(error @ Error::NoSuchProfile(_)) => error,
        found => return Ok(found?),
    };
    let interface = context.interface(name);
    let Ok(device) = manager.device(&interface).await else {
        bail!(error);
    };
    match device.active {
        Some(active) => Ok(manager.profile(&active.uuid).await?),
        None => bail!("{interface} does not use a profile"),
    }
}

async fn apply(
    context: &Context,
    manager: &Manager,
    roles: &[String],
    args: &ChangeArgs,
) -> Result<ExitCode> {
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
    let mut code = ExitCode::SUCCESS;
    for port in ports {
        let devices = manager.devices().await?;
        let device = devices
            .iter()
            .find(|device| device.interface == port.interface);
        let applied = match device {
            Some(device) if device.active.is_some() => {
                Some(manager.applied(&port.interface).await?.0)
            }
            _ => None,
        };
        let profiles = manager.profiles().await?;
        let interface = port.interface.clone();
        let (change, diffs) = match port.plan(device, &profiles, applied.as_ref())? {
            Plan::Nothing => {
                print::done(context.json, &format!("{} is as it should be.", port.role))?;
                continue;
            }
            Plan::NoAdapter => {
                print::note!("{}: there is no adapter {interface}.", port.role);
                code = ExitCode::FAILURE;
                continue;
            }
            Plan::Update {
                profile,
                settings,
                diffs,
            } => {
                let storage = Storage::Disk;
                (
                    Change::Update {
                        profile,
                        settings,
                        storage,
                    },
                    diffs,
                )
            }
            Plan::Apply { profile, diffs } => (
                Change::Activate {
                    profile,
                    interface: interface.clone(),
                },
                diffs,
            ),
            Plan::Add(settings) => {
                let diffs = Settings::new().diff(&settings);
                let storage = Storage::Disk;
                let interface = interface.clone();
                (
                    Change::Add {
                        settings,
                        interface,
                        storage,
                    },
                    diffs,
                )
            }
        };
        let what = format!("set up {} ({interface})", port.role);
        let result = make(context, manager, &what, &change, &diffs, args).await?;
        if result != ExitCode::SUCCESS {
            return Ok(result);
        }
        // A profile can be right on disk while the adapter still has other settings.
        if !args.dry_run && matches!(change, Change::Update { .. }) {
            let profile = find(context, manager, &interface).await;
            if profile.is_err() {
                print::note!("{}: the profile is stored, but not in use yet.", port.role);
                code = ExitCode::FAILURE;
            }
        }
    }
    Ok(code)
}

async fn set(
    context: &Context,
    manager: &Manager,
    name: &str,
    assignments: &[String],
    temporary: bool,
    args: &ChangeArgs,
) -> Result<ExitCode> {
    let profile = find(context, manager, name).await?;
    if temporary {
        return set_temporarily(context, manager, &profile, assignments, args).await;
    }
    let mut settings = profile.settings.clone();
    assign(&mut settings, assignments)?;
    let diffs = profile.settings.diff(&settings);
    if diffs.is_empty() {
        print::done(
            context.json,
            &format!("{:?} has these settings already.", profile.id),
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    let what = format!("change {:?}", profile.id);
    let storage = profile.storage();
    let profile = Box::new(profile);
    let change = Change::Update {
        profile,
        settings,
        storage,
    };
    make(context, manager, &what, &change, &diffs, args).await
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

/// Gives the adapter other settings, and takes them back if that cuts the connection.
async fn set_temporarily(
    context: &Context,
    manager: &Manager,
    profile: &Profile,
    assignments: &[String],
    args: &ChangeArgs,
) -> Result<ExitCode> {
    let devices = manager.devices().await?;
    let device = devices.iter().find(|device| {
        let active = device.active.as_ref();
        active.is_some_and(|active| active.uuid == profile.uuid)
    });
    let Some(device) = device else {
        bail!("no adapter uses {:?}", profile.id);
    };
    let interface = device.interface.as_str();
    let (before, version) = manager.applied(interface).await?;
    let mut settings = before.clone();
    assign(&mut settings, assignments)?;
    let diffs = before.diff(&settings);
    let what = format!("change {interface} until its profile is used again");
    print::plan(&what, &diffs, args.dry_run, context.json)?;
    if args.dry_run || diffs.is_empty() {
        return Ok(ExitCode::SUCCESS);
    }
    let checks = connection_checks(&context.layout);
    let (checks, _) = connection_check::working(&checks).await;
    manager.reapply_with(interface, &settings, version).await?;
    if args.no_guard {
        print::done(context.json, "Changed.")?;
        return Ok(ExitCode::SUCCESS);
    }
    let mut report = connection_check::WatchReport::default();
    let (hold, grace) = (
        Duration::from_secs(args.hold),
        Duration::from_secs(args.grace),
    );
    let mut progress = |text: &str| print::note!("Guard: {text}.");
    let watch = connection_check::watch(&checks, hold, grace, &mut report, &mut progress);
    let failure = tokio::select! {
        () = stop_signal()? => Some("told to stop".to_owned()),
        failure = watch => failure,
    };
    let Some(why) = failure else {
        print::done(context.json, "Changed, and the connection survived it.")?;
        return Ok(ExitCode::SUCCESS);
    };
    print::note!("Guard: undoing the change: {why}.");
    manager.reapply_with(interface, &before, 0).await?;
    print::note!("The old settings are back.");
    Ok(ExitCode::FAILURE)
}

async fn use_network(
    context: &Context,
    manager: &Manager,
    name: &str,
    args: &ChangeArgs,
) -> Result<ExitCode> {
    let Some(network) = context.layout.network(name) else {
        bail!("the configuration file has no WiFi network {name:?}");
    };
    let devices = manager.devices().await?;
    let device = devices.iter().find(|device| device.kind == "wifi");
    let Some(device) = device else {
        bail!("this computer has no WiFi");
    };
    let interface = device.interface.clone();
    let profiles = manager.profiles().await?;
    let known = profiles
        .into_iter()
        .filter(|profile| profile.settings.ssid().as_deref() == Some(network.ssid.as_bytes()))
        .find(|profile| {
            let wanted = profile.settings.interface();
            wanted.is_none_or(|wanted| wanted == interface)
        });
    let in_use = device.active.as_ref().map(|active| active.uuid.as_str());
    let change = match known {
        Some(profile) if in_use == Some(&profile.uuid) => {
            print::done(
                context.json,
                &format!("{} is in use already.", network.role),
            )?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(profile) => Change::Activate {
            profile: Box::new(profile),
            interface: interface.clone(),
        },
        None => Change::Add {
            settings: Settings::wifi(&network.role, &network.ssid, &network.password)?,
            interface: interface.clone(),
            storage: Storage::Disk,
        },
    };
    let what = format!("use the network {} on {interface}", network.role);
    make(context, manager, &what, &change, &[], args).await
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
        ProfilesCommand::Restore { file, last, change } => {
            let file = match file {
                Some(file) => file,
                None if last => newest_file(&state_directory()?)?,
                None => bail!("there is no file to restore"),
            };
            return restore(context, manager, &read_snapshot(&file)?, &change).await;
        }
        ProfilesCommand::Delete { profile, yes } => {
            let profile = manager.profile(&profile).await?;
            if !yes {
                bail!("this deletes {:?}. Add --yes to do it", profile.id);
            }
            remember(manager).await?;
            manager.delete(&profile).await?;
            print::done(context.json, &format!("{:?} is deleted.", profile.id))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn restore(
    context: &Context,
    manager: &Manager,
    snapshot: &Snapshot,
    args: &ChangeArgs,
) -> Result<ExitCode> {
    let (changes, _) = snapshot.plan(manager).await?;
    if args.dry_run {
        for change in &changes {
            print::plan(&describe(change), &diffs_of(change), true, context.json)?;
        }
    }
    // One change can make others unnecessary. A limit, in case one of them does not stick.
    for _ in 0..changes.len() + 1 {
        if args.dry_run {
            break;
        }
        let (changes, _) = snapshot.plan(manager).await?;
        let Some(change) = changes.first() else {
            break;
        };
        let (what, diffs) = (describe(change), diffs_of(change));
        let result = make(context, manager, &what, change, &diffs, args).await?;
        if result != ExitCode::SUCCESS {
            return Ok(result);
        }
    }
    let (left, problems) = snapshot.plan(manager).await?;
    for problem in &problems {
        print::note!("Not restored: {problem}.");
    }
    if args.dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    for change in &left {
        print::note!("Still to do: {}.", describe(change));
    }
    if left.is_empty() && problems.is_empty() {
        print::done(context.json, "The profiles are as they were.")?;
        return Ok(ExitCode::SUCCESS);
    }
    Ok(ExitCode::FAILURE)
}

fn describe(change: &Change) -> String {
    match change {
        Change::Update { profile, .. } => format!("change {:?}", profile.id),
        Change::Add {
            settings,
            interface,
            ..
        } => {
            format!(
                "add {:?} for {interface}",
                settings.id().unwrap_or_default()
            )
        }
        Change::Activate { profile, interface } => format!("use {:?} on {interface}", profile.id),
        Change::Disconnect { interface } => format!("take {interface} down"),
    }
}

fn diffs_of(change: &Change) -> Vec<PropertyDiff> {
    match change {
        Change::Update {
            profile, settings, ..
        } => profile.settings.diff(settings),
        Change::Add { settings, .. } => Settings::new().diff(settings),
        _ => Vec::new(),
    }
}

/// Makes a change, after storing all profiles.
async fn make(
    context: &Context,
    manager: &Manager,
    what: &str,
    change: &Change,
    diffs: &[PropertyDiff],
    args: &ChangeArgs,
) -> Result<ExitCode> {
    print::plan(what, diffs, args.dry_run, context.json)?;
    if args.dry_run {
        return Ok(ExitCode::SUCCESS);
    }
    remember(manager).await?;
    if args.no_guard {
        let done = manager.change(change).await?;
        print::change_done(&done, None, context.json)?;
        return Ok(ExitCode::SUCCESS);
    }
    let guard = Guard {
        hold: Duration::from_secs(args.hold),
        grace: Duration::from_secs(args.grace),
        settle: Duration::from_secs(args.settle),
        ..Guard::new(connection_checks(&context.layout))
    };
    let expected = Expected::of(change)?;
    let said = Cell::new(false);
    let guarded = manager
        .change_guarded(
            change,
            &guard,
            async || expected.missing().await,
            stop_signal()?,
            |text| {
                said.set(true);
                print::note!("Guard: {text}.");
            },
        )
        .await?;
    Ok(match guarded {
        Guarded::Kept(done, report) => {
            print::change_done(&done, Some(&report), context.json)?;
            ExitCode::SUCCESS
        }
        Guarded::Undone {
            reason,
            outcome,
            report,
        } => {
            print::undone(&reason, &outcome, &report, context.json)?;
            ExitCode::FAILURE
        }
        _ => ExitCode::FAILURE,
    })
}

/// The effect that a change is meant to have, as the kernel sees it.
struct Expected {
    kernel: Kernel,
    interface: Option<String>,
    settings: Option<Settings>,
    down: bool,
    wifi: Option<Vec<u8>>,
}

impl Expected {
    fn of(change: &Change) -> Result<Self> {
        let (interface, settings) = match change {
            Change::Update {
                settings, profile, ..
            } => {
                // A profile that is not in use has no effect.
                let interface = settings.interface().or(profile.settings.interface());
                (interface.map(str::to_owned), Some(settings.clone()))
            }
            Change::Add {
                settings,
                interface,
                ..
            } => (Some(interface.clone()), Some(settings.clone())),
            Change::Activate { profile, interface } => {
                (Some(interface.clone()), Some(profile.settings.clone()))
            }
            Change::Disconnect { interface } => (Some(interface.clone()), None),
        };
        Ok(Self {
            kernel: Kernel::open()?,
            interface,
            wifi: settings.as_ref().and_then(Settings::ssid),
            settings,
            down: matches!(change, Change::Disconnect { .. }),
        })
    }

    /// What is not there yet.
    async fn missing(&self) -> host_network::Result<Vec<String>> {
        let Some(interface) = &self.interface else {
            return Ok(Vec::new());
        };
        let adapter = match self.kernel.adapter(interface).await {
            Err(Error::NoSuchAdapter(_)) if self.down => return Ok(Vec::new()),
            adapter => adapter?,
        };
        let mut missing = Vec::new();
        if self.down {
            let global = adapter
                .addresses
                .iter()
                .find(|address| address.scope == Scope::Global);
            if let Some(address) = global {
                missing.push(format!(
                    "{interface} still has the address {}",
                    address.cidr
                ));
            }
            return Ok(missing);
        }
        let Some(settings) = &self.settings else {
            return Ok(missing);
        };
        for wanted in settings.addresses() {
            let there = adapter
                .addresses
                .iter()
                .any(|address| address.cidr == wanted && !address.tentative && !address.duplicate);
            if !there {
                missing.push(format!("{interface} does not have the address {wanted}"));
            }
        }
        let method = settings.get("ipv4.method")?;
        let needs_address = method.as_deref() == Some("auto");
        if needs_address
            && !adapter
                .addresses
                .iter()
                .any(|address| address.cidr.address.is_ipv4())
        {
            missing.push(format!("{interface} has no IPv4 address"));
        }
        if settings.get("ipv4.never-default")?.as_deref() == Some("yes") {
            let routes = self.kernel.routes().await?;
            let default = routes.iter().any(|route| {
                route.to.is_none() && route.interface.as_deref() == Some(interface.as_str())
            });
            if default {
                missing.push(format!("{interface} has a default route"));
            }
        }
        if let Some(ssid) = &self.wifi {
            let link = Wifi::open()?.link(adapter.index).await?;
            let joined = link.and_then(|link| link.ssid);
            if joined.as_deref().map(str::as_bytes) != Some(ssid) {
                missing.push(format!("{interface} has not joined the network"));
            }
        }
        Ok(missing)
    }
}

/// Where the profiles are stored before each change.
fn state_directory() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let base = match base {
        Some(base) => base,
        None => {
            let home = std::env::var_os("HOME").context("HOME is not set")?;
            Path::new(&home).join(".local/state")
        }
    };
    Ok(base.join("host-network"))
}

/// Stores all profiles, so that `profiles restore --last` can undo the next change.
async fn remember(manager: &Manager) -> Result<()> {
    let directory = state_directory()?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .with_context(|| format!("cannot make {}", directory.display()))?;
    let snapshot = Snapshot::take(manager).await?;
    let time = SystemTime::now().duration_since(UNIX_EPOCH);
    let time = time.unwrap_or_default().as_millis();
    let file = directory.join(format!("before-{time:013}.json"));
    write_private(&file, &snapshot)?;
    let mut files = stored_files(&directory)?;
    files.reverse();
    for old in files.iter().skip(KEPT) {
        // It does not matter much if it stays.
        let _ = fs::remove_file(old);
    }
    Ok(())
}

/// The stored files, oldest first.
fn stored_files(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let entries =
        fs::read_dir(directory).with_context(|| format!("cannot read {}", directory.display()))?;
    for entry in entries {
        let path = entry?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        if name.is_some_and(|name| name.starts_with("before-") && name.ends_with(".json")) {
            files.push(path);
        }
    }
    // Times have the same number of digits.
    files.sort();
    Ok(files)
}

fn newest_file(directory: &Path) -> Result<PathBuf> {
    let files = stored_files(directory)?;
    files.into_iter().last().context("no change was made yet")
}

fn write_private(path: &Path, snapshot: &Snapshot) -> Result<()> {
    let text = serde_json::to_string_pretty(snapshot)?;
    let partial = path.with_extension("partial");
    let write = || -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&partial)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&partial, path)
    };
    write().with_context(|| format!("cannot write {}", path.display()))
}

fn read_snapshot(path: &Path) -> Result<Snapshot> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not a snapshot", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignments_are_parsed() {
        let mut settings = Settings::new();
        let assignments = [
            "ipv4.method=manual",
            "ipv4.addresses=192.0.2.2/24",
            "wifi.ssid=a=b",
        ];
        assign(&mut settings, &assignments.map(str::to_owned)).unwrap();
        assert_eq!(settings.get("wifi.ssid").unwrap().unwrap(), "a=b");
        assert_eq!(settings.addresses().len(), 1);
        for wrong in ["ipv4.method", "ipv4.method=static", "nonsense=1"] {
            assert!(
                assign(&mut settings, &[wrong.to_owned()]).is_err(),
                "{wrong}"
            );
        }
    }

    #[test]
    fn the_newest_stored_file_is_found() {
        let directory = tempfile::tempdir().unwrap();
        assert!(newest_file(directory.path()).is_err());
        for name in [
            "before-1700000001.json",
            "before-1700000002.json",
            "other.json",
        ] {
            write_private(&directory.path().join(name), &Snapshot::default()).unwrap();
        }
        let newest = newest_file(directory.path()).unwrap();
        assert!(newest.ends_with("before-1700000002.json"));
        assert_eq!(read_snapshot(&newest).unwrap(), Snapshot::default());
        assert_eq!(stored_files(directory.path()).unwrap().len(), 2);
    }
}
