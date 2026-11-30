//! The library against this computer's real NetworkManager. Ignored unless asked for.
//!
//! * `just host-test-read` only reads.
//! * `just host-test-write` makes changes to an adapter that only exists for the test. NetworkManager makes
//!   it, and keeps its profile in memory. The next run removes what one that was killed left behind. Nothing
//!   must get to disk: deleting it there makes netplan rewrite all of its files.
//!
//! The README has the strategy. These tests never touch a real adapter.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::pending;
use std::time::Duration;

use connection_check::ConnectionCheck;
use host_network::facts::{Facts, INTERNET};
use host_network::guard::UndoReason;
use host_network::health::judge;
use host_network::kernel::AdapterKind;
use host_network::manager::{Applied, Profile, Storage};
use host_network::resolver::Resolver;
use host_network::{Change, Guard, Guarded, Layout, Manager, Settings};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use zbus::OwnedVariant;

const PROFILE: &str = "zz-test";
const ADAPTER: &str = "zztest0";

/// The files that profiles are stored in on Ubuntu, with their sizes and when they were written.
fn files() -> BTreeSet<String> {
    let entries = std::fs::read_dir("/etc/netplan").into_iter().flatten();
    entries
        .flatten()
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let metadata = entry.metadata().unwrap();
            let (length, modified) = (metadata.len(), metadata.modified().unwrap());
            format!("{name} {length} {modified:?}")
        })
        .collect()
}

/// All profiles and what uses them, without what NetworkManager keeps track of by itself.
async fn everything(manager: &Manager) -> BTreeMap<String, String> {
    let mut all = BTreeMap::new();
    all.insert("files".to_owned(), format!("{:?}", files()));
    for profile in manager.profiles().await.unwrap() {
        let mut settings = profile.settings.list();
        settings.remove("connection.timestamp");
        settings.remove("802-11-wireless.seen-bssids");
        all.insert(profile.uuid, format!("{} {settings:?}", profile.in_memory));
    }
    for device in manager.devices().await.unwrap() {
        let active = device.active.map(|active| active.uuid);
        let text = format!("{active:?} {}", device.autoconnect);
        all.insert(device.interface, text);
    }
    all
}

async fn remove_leftovers(manager: &Manager) {
    for profile in manager.profiles().await.unwrap() {
        if profile.id == PROFILE {
            manager.delete(&profile).await.unwrap();
        }
    }
}

fn settings(address: &str) -> Settings {
    let mut settings = Settings::dummy(PROFILE, ADAPTER).unwrap();
    settings.isolate(ADAPTER, address.parse().unwrap()).unwrap();
    settings.set("connection.autoconnect", "no").unwrap();
    settings
}

/// The addresses that the kernel has.
fn kernel_has(address: &str) -> bool {
    // An address can be used exactly when this computer has it.
    std::net::UdpSocket::bind((address, 0)).is_ok()
}

async fn eventually(check: impl Fn() -> bool) -> bool {
    for _ in 0..50 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
#[ignore = "reads this computer's configuration"]
async fn read_adapters_and_profiles() {
    let manager = Manager::connect().await.unwrap();
    let overview = manager.overview().await.unwrap();
    assert!(!overview.permissions.is_empty());
    let devices = manager.devices().await.unwrap();
    assert!(devices.iter().any(|device| device.kind == "loopback"));
    for device in devices.iter().filter(|device| device.active.is_some()) {
        manager.applied(&device.interface).await.unwrap();
    }
    for profile in manager.profiles().await.unwrap() {
        assert!(!profile.uuid.is_empty());
    }
}

#[tokio::test]
#[ignore = "reads this computer's configuration"]
async fn read_everything() {
    let mut facts = Facts::read(Layout::default()).await;
    facts.ask().await;
    assert!(facts.unread.is_empty(), "{:?}", facts.unread);
    assert!(facts.overview.is_some() && facts.profiles.is_some());
    let adapters = facts.adapters.as_deref().unwrap();
    let hardware = adapters.iter().filter(|one| one.device.is_some());
    assert!(hardware.clone().any(|adapter| adapter.counters.is_some()));
    for adapter in hardware {
        // Drivers do not have to know everything, so `EthernetLink::unread` does not matter.
        let is_read = match adapter.kind {
            AdapterKind::Ethernet => facts.cables.contains_key(&adapter.name),
            AdapterKind::Wifi => facts.wifi.as_ref().unwrap().contains_key(&adapter.name),
            _ => true,
        };
        assert!(is_read, "{} is not read", adapter.name);
    }
    assert!(!facts.routes.as_deref().unwrap().is_empty());
    let rules = facts.rules.as_deref().unwrap();
    assert!(rules.iter().any(|rule| rule.is_usual()), "{rules:?}");
    assert!(!facts.dns.as_ref().unwrap().links.is_empty());
    for address in INTERNET {
        assert!(facts.paths.contains_key(&address));
    }
    // NetworkManager and the kernel have to agree about the adapters that are in use.
    let devices = facts.devices.as_deref().unwrap();
    for device in devices.iter().filter(|device| device.active.is_some()) {
        let name = &device.interface;
        assert!(facts.adapter(name).is_some(), "{name} is not in the kernel");
        assert!(facts.applied.contains_key(name), "{name} has no settings");
    }
    for finding in judge(&facts) {
        eprintln!("{:?} {}: {}", finding.severity, finding.area, finding.text);
    }
}

#[tokio::test]
#[ignore = "asks other services, and devices on the local networks"]
async fn read_names() {
    let resolver = Resolver::connect().await.unwrap();
    let found = resolver.lookup("localhost", None, None).await.unwrap();
    assert!(found.addresses.iter().all(|one| one.address.is_loopback()));
    resolver.browse_mdns(Duration::from_secs(1)).await.unwrap();
}

#[tokio::test]
#[ignore = "makes an adapter, and removes it again"]
async fn write_profile_of_a_test_adapter() {
    let manager = Manager::connect().await.unwrap();
    remove_leftovers(&manager).await;
    let before = everything(&manager).await;
    let result = exercise(&manager).await;
    remove_leftovers(&manager).await;
    result.unwrap();
    assert!(eventually(|| !kernel_has("192.0.2.2") && !kernel_has("192.0.2.3")).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(everything(&manager).await, before);
}

#[tokio::test]
#[ignore = "makes an adapter, and removes it again"]
async fn write_profile_that_is_not_used_by_itself() {
    let manager = Manager::connect().await.unwrap();
    remove_leftovers(&manager).await;
    let before = everything(&manager).await;
    let result = block(&manager).await;
    remove_leftovers(&manager).await;
    result.unwrap();
    assert!(eventually(|| !kernel_has("192.0.2.2")).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(everything(&manager).await, before);
}

/// What undoing relies on if no adapter uses the undone profile any more: the flag 0x20.
///
/// One profile is used, as [`Manager::add`] keeps it from being used by itself until then, and no update ends that.
/// Then another one takes its adapter, and goes away again. Without the flag, the first one has to come back.
async fn block(manager: &Manager) -> Result<(), String> {
    for updates in [&[0][..], &[0x20], &[0x20, 0]] {
        let mut waiting = settings("192.0.2.2/24");
        waiting.set("connection.autoconnect", "yes").map_err(text)?;
        let waiting = manager.add(&waiting, Storage::Memory).await;
        let waiting = waiting.map_err(text)?;
        let other = settings("192.0.2.3/24");
        let other = manager.add(&other, Storage::Memory).await.map_err(text)?;
        check(waiting.in_memory && other.in_memory, "a profile is on disk")?;
        for profile in [&waiting, &other] {
            manager.activate(profile, None).await.map_err(text)?;
        }
        for flags in updates {
            let updated = update2(&waiting, *flags).await;
            updated.map_err(|error| error.to_string())?;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        check(
            kernel_has("192.0.2.3") && !kernel_has("192.0.2.2"),
            "the adapter went back too early",
        )?;
        manager.delete(&other).await.map_err(text)?;
        let by_itself = eventually(|| kernel_has("192.0.2.2")).await;
        let what = format!("updates {updates:x?}, used by itself: {by_itself}");
        check(by_itself != updates.contains(&0x20), &what)?;
        if !by_itself {
            manager.activate(&waiting, None).await.map_err(text)?;
            check(
                eventually(|| kernel_has("192.0.2.2")).await,
                "it cannot be used on purpose",
            )?;
        }
        remove_leftovers(manager).await;
        check(
            eventually(|| !kernel_has("192.0.2.2")).await,
            "its adapter stays",
        )?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "makes an adapter, and removes it again"]
async fn write_undone_use_of_a_profile() {
    let manager = Manager::connect().await.unwrap();
    remove_leftovers(&manager).await;
    let before = everything(&manager).await;
    let result = use_for_a_while(&manager).await;
    remove_leftovers(&manager).await;
    result.unwrap();
    assert!(eventually(|| !kernel_has("192.0.2.2") && !kernel_has("192.0.2.3")).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(everything(&manager).await, before);
}

/// The adapter goes back. The undone profile does not come back, other than in [`block`], where nothing was undone.
async fn use_for_a_while(manager: &Manager) -> Result<(), String> {
    for stop in [false, true] {
        let usual = settings("192.0.2.3/24");
        let usual = manager.add(&usual, Storage::Memory).await.map_err(text)?;
        let mut other = settings("192.0.2.2/24");
        other.set("connection.autoconnect", "yes").map_err(text)?;
        let other = manager.add(&other, Storage::Memory).await.map_err(text)?;
        check(usual.in_memory && other.in_memory, "a profile is on disk")?;
        manager.activate(&usual, None).await.map_err(text)?;
        let change = Change::Activate {
            profile: Box::new(other.clone()),
            interface: ADAPTER.to_owned(),
        };
        let notes = undone(manager, &change, stop).await?;
        check(
            matches!(&notes[..], [note] if note.contains("by itself until")),
            &format!("{notes:?}"),
        )?;
        manager.delete(&usual).await.map_err(text)?;
        check(
            !eventually(|| kernel_has("192.0.2.2")).await,
            "the undone profile came back",
        )?;
        remove_leftovers(manager).await;
        check(
            eventually(|| !kernel_has("192.0.2.2")).await,
            "its adapter stays",
        )?;
    }
    Ok(())
}

/// Stores the profile as it is, with `flags` that the library only has for undoing. Without a flag for where it is
/// stored, it stays in memory.
async fn update2(profile: &Profile, flags: u32) -> zbus::Result<()> {
    const MANAGER: &str = "/org/freedesktop/NetworkManager/Settings";
    const SETTINGS: &str = "org.freedesktop.NetworkManager.Settings";
    const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
    let bus = zbus::Connection::system().await?;
    let name = Some("org.freedesktop.NetworkManager");
    let uuid = profile.uuid.as_str();
    let found = bus
        .call_method(name, MANAGER, Some(SETTINGS), "GetConnectionByUuid", &uuid)
        .await?;
    let path: zbus::OwnedObjectPath = found.body().deserialize()?;
    let read = bus
        .call_method(name, path.as_str(), Some(CONNECTION), "GetSettings", &())
        .await?;
    let settings: HashMap<String, HashMap<String, OwnedVariant>> = read.body().deserialize()?;
    let options: HashMap<String, OwnedVariant> = HashMap::new();
    let body = (settings, flags, options);
    bus.call_method(name, path.as_str(), Some(CONNECTION), "Update2", &body)
        .await?;
    Ok(())
}

fn text(error: host_network::Error) -> String {
    error.chain()
}

/// Returns errors instead of panicking, so that the caller can clean up.
fn check(good: bool, what: &str) -> Result<(), String> {
    if good { Ok(()) } else { Err(what.to_owned()) }
}

fn update(profile: &Profile, storage: Storage, address: &str) -> Result<Change, String> {
    let mut settings = profile.settings.clone();
    settings.set("ipv4.addresses", address).map_err(text)?;
    Ok(Change::Update {
        profile: Box::new(profile.clone()),
        settings,
        storage,
        activate_on: None,
    })
}

async fn exercise(manager: &Manager) -> Result<(), String> {
    let wanted = settings("192.0.2.2/24");
    let added = manager.add(&wanted, Storage::Memory).await.map_err(text)?;
    check(added.in_memory, "the profile is on disk")?;
    check(
        added.settings.diff(&wanted).is_empty(),
        "the stored settings differ",
    )?;
    let device = manager.activate(&added, None).await.map_err(text)?;
    check(device.interface == ADAPTER, "another adapter came up")?;
    check(device.kind == "dummy", "it is of another kind")?;
    check(
        eventually(|| kernel_has("192.0.2.2")).await,
        "there is no address",
    )?;

    // Another address, while it is up.
    let change = update(&added, Storage::Keep, "192.0.2.3/24")?;
    let done = manager.change(&change).await;
    let done = done.map_err(|failed| text(failed.error))?;
    check(done.applied == Applied::Reapplied, "it was taken down")?;
    check(
        eventually(|| kernel_has("192.0.2.3") && !kernel_has("192.0.2.2")).await,
        "the address is the old one",
    )?;

    // The same profile that was read before: somebody else changed it.
    let stale = manager.change(&change).await;
    check(stale.is_err(), "a stale change was accepted")?;

    // Settings for a while only.
    let change = temporary("192.0.2.2/24", manager).await?;
    let done = manager.change(&change).await;
    done.map_err(|failed| text(failed.error))?;
    check(
        eventually(|| kernel_has("192.0.2.2")).await,
        "there is no temporary address",
    )?;
    manager.reapply(ADAPTER).await.map_err(text)?;
    check(
        eventually(|| !kernel_has("192.0.2.2")).await,
        "the temporary address stayed",
    )?;

    for stop in [false, true] {
        // The second one would only be moved to disk if it was kept.
        for storage in [Storage::Keep, Storage::Disk] {
            let current = manager.profile(PROFILE).await.map_err(text)?;
            let change = update(&current, storage, "192.0.2.2/24")?;
            undone(manager, &change, stop).await?;
        }
        let change = temporary("192.0.2.2/24", manager).await?;
        let notes = undone(manager, &change, stop).await?;
        check(notes.is_empty(), &format!("{notes:?}"))?;
    }

    // An adapter that cannot come up.
    manager.disconnect(ADAPTER).await.map_err(text)?;
    check(
        eventually(|| !kernel_has("192.0.2.3")).await,
        "it stayed up",
    )
}

/// Another address for the adapter, for a while.
async fn temporary(address: &str, manager: &Manager) -> Result<Change, String> {
    let (mut settings, version) = manager.applied(ADAPTER).await.map_err(text)?;
    settings.set("ipv4.addresses", address).map_err(text)?;
    Ok(Change::Reapply {
        interface: ADAPTER.to_owned(),
        settings,
        version,
    })
}

/// Makes a change that breaks something, or that is stopped. It must leave nothing behind. Returns what cannot be
/// compared.
async fn undone(manager: &Manager, change: &Change, stop: bool) -> Result<Vec<String>, String> {
    let before = everything(manager).await;
    let (applied, _) = manager.applied(ADAPTER).await.map_err(text)?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    let guard = Guard {
        hold: Duration::from_secs(60),
        grace: Duration::from_secs(1),
        settle: Duration::from_secs(5),
        retry: Duration::from_millis(500),
        give_up: Duration::from_secs(60),
        checks: vec![ConnectionCheck::device("test", address, None)],
        required: Vec::new(),
    };
    let effect = async || {
        let missing = (!kernel_has("192.0.2.2")).then(|| "there is no address".to_owned());
        Ok(missing.into_iter().collect())
    };
    let (sender, receiver) = oneshot::channel();
    let mut sender = Some(sender);
    let mut listener = Some(listener);
    let stopped = async {
        if receiver.await.is_err() {
            pending().await
        }
    };
    let result = manager
        .change_guarded(change, &guard, effect, stopped, |text| {
            eprintln!("Guard: {text}.");
            if !text.starts_with("changed") {
                return;
            }
            if stop {
                let _ = sender.take().map(|sender| sender.send(()));
            } else {
                listener.take();
            }
        })
        .await
        .map_err(text)?;
    let Guarded::Undone {
        reason,
        outcome,
        notes,
        ..
    } = result
    else {
        return Err(format!("the change was kept: {result:?}"));
    };
    let wanted = match reason {
        UndoReason::Stopped => stop,
        UndoReason::ConnectionFailed(_) => !stop,
        _ => false,
    };
    check(wanted, &reason.to_string())?;
    outcome?;
    check(
        eventually(|| kernel_has("192.0.2.3") && !kernel_has("192.0.2.2")).await,
        "the address was not put back",
    )?;
    let (now, _) = manager.applied(ADAPTER).await.map_err(text)?;
    check(
        applied.diff_applied(&now).is_empty(),
        "the adapter's settings were not put back",
    )?;
    let now = everything(manager).await;
    check(now == before, "something else is not as it was")?;
    Ok(notes)
}
