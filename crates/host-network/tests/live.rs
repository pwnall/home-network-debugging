//! The library against this computer's real NetworkManager. Ignored unless asked for.
//!
//! * `just host-test-read` only reads.
//! * `just host-test-write` makes changes to an adapter that only exists for the test. NetworkManager makes
//!   it, and keeps its profile in memory, so that nothing is left after a restart.
//!
//! The README has the strategy. These tests never touch a real adapter.

use std::collections::BTreeMap;
use std::future::pending;
use std::time::Duration;

use connection_check::ConnectionCheck;
use host_network::facts::Facts;
use host_network::guard::UndoReason;
use host_network::health::judge;
use host_network::manager::{Applied, Storage};
use host_network::{Change, Guard, Guarded, Layout, Manager, Settings};
use tokio::net::TcpListener;

const PROFILE: &str = "zz-test";
const ADAPTER: &str = "zztest0";

/// All profiles and what uses them, without what NetworkManager keeps track of by itself.
async fn everything(manager: &Manager) -> BTreeMap<String, String> {
    let mut all = BTreeMap::new();
    for profile in manager.profiles().await.unwrap() {
        let mut settings = profile.settings.list();
        settings.remove("connection.timestamp");
        settings.remove("802-11-wireless.seen-bssids");
        all.insert(profile.uuid, format!("{} {settings:?}", profile.in_memory));
    }
    for device in manager.devices().await.unwrap() {
        let active = device.active.map(|active| active.uuid);
        all.insert(device.interface, format!("{active:?}"));
    }
    all
}

async fn remove_leftovers(manager: &Manager) {
    while let Ok(profile) = manager.profile(PROFILE).await {
        manager.delete(&profile).await.unwrap();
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
    let facts = Facts::read(Layout::default()).await;
    assert!(facts.unread.is_empty(), "{:?}", facts.unread);
    assert!(facts.overview.is_some() && facts.dns.is_some());
    assert!(!facts.adapters.is_empty() && !facts.routes.is_empty());
    // NetworkManager and the kernel have to agree about the adapters that are in use.
    for device in facts
        .devices
        .iter()
        .filter(|device| device.active.is_some())
    {
        let adapter = facts.adapter(&device.interface);
        assert!(
            adapter.is_some(),
            "{} is not in the kernel",
            device.interface
        );
    }
    for finding in judge(&facts) {
        eprintln!("{:?} {}: {}", finding.severity, finding.area, finding.text);
    }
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

/// Returns errors instead of panicking, so that the caller can clean up.
async fn exercise(manager: &Manager) -> Result<(), String> {
    let check = |good: bool, what: &str| if good { Ok(()) } else { Err(what.to_owned()) };
    let text = |error: host_network::Error| error.chain();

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
    let update = |profile: &host_network::manager::Profile, name: &str, value: &str| {
        let mut settings = profile.settings.clone();
        settings.set(name, value).map_err(text)?;
        Ok::<_, String>(Change::Update {
            profile: Box::new(profile.clone()),
            settings,
            storage: Storage::Memory,
        })
    };
    let change = update(&added, "ipv4.addresses", "192.0.2.3/24")?;
    let done = manager.change(&change).await.map_err(text)?;
    check(done.applied == Applied::Reapplied, "it was taken down")?;
    check(
        eventually(|| kernel_has("192.0.2.3") && !kernel_has("192.0.2.2")).await,
        "the address is the old one",
    )?;

    // The same profile that was read before: somebody else changed it.
    let stale = manager.change(&change).await;
    check(stale.is_err(), "a stale change was accepted")?;

    // Settings for a while only.
    let (mut other, version) = manager.applied(ADAPTER).await.map_err(text)?;
    other.set("ipv4.addresses", "192.0.2.2/24").map_err(text)?;
    manager
        .reapply_with(ADAPTER, &other, version)
        .await
        .map_err(text)?;
    check(
        eventually(|| kernel_has("192.0.2.2")).await,
        "there is no temporary address",
    )?;
    manager.reapply(ADAPTER).await.map_err(text)?;
    check(
        eventually(|| !kernel_has("192.0.2.2")).await,
        "the temporary address stayed",
    )?;

    // A change that breaks something.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    let guard = Guard {
        hold: Duration::from_secs(60),
        grace: Duration::from_secs(1),
        settle: Duration::from_secs(5),
        retry: Duration::from_millis(500),
        checks: vec![ConnectionCheck::device("test", address, None)],
    };
    let current = manager.profile(PROFILE).await.map_err(text)?;
    let change = update(&current, "ipv4.addresses", "192.0.2.2/24")?;
    let mut listener = Some(listener);
    let effect = async || {
        let missing = (!kernel_has("192.0.2.2")).then(|| "there is no address".to_owned());
        Ok(missing.into_iter().collect())
    };
    let result = manager
        .change_guarded(&change, &guard, effect, pending(), |text| {
            eprintln!("Guard: {text}.");
            if text.starts_with("changed") {
                listener.take();
            }
        })
        .await
        .map_err(text)?;
    let Guarded::Undone {
        reason, outcome, ..
    } = result
    else {
        return Err(format!("the change was kept: {result:?}"));
    };
    check(
        matches!(reason, UndoReason::ConnectionFailed(_)),
        &reason.to_string(),
    )?;
    outcome?;
    check(
        eventually(|| kernel_has("192.0.2.3") && !kernel_has("192.0.2.2")).await,
        "the address was not put back",
    )?;
    let now = manager.profile(PROFILE).await.map_err(text)?;
    check(
        now.settings.diff(&current.settings).is_empty(),
        "the settings were not put back",
    )?;

    // An adapter that cannot come up.
    manager.disconnect(ADAPTER).await.map_err(text)?;
    check(
        eventually(|| !kernel_has("192.0.2.3")).await,
        "it stayed up",
    )
}
