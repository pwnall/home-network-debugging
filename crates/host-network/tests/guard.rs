//! Guarded changes against a fake NetworkManager.

mod support;

use std::cell::RefCell;
use std::future::{pending, ready};
use std::time::Duration;

use connection_check::ConnectionCheck;
use host_network::guard::UndoReason;
use host_network::layout::{Plan, Port};
use host_network::manager::{Applied, Storage};
use host_network::{Change, Guard, Guarded, Manager, Settings, Snapshot};
use support::{Fake, cidr};
use tokio::net::TcpListener;

async fn guard() -> (TcpListener, Guard) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let guard = Guard {
        hold: Duration::from_millis(20),
        grace: Duration::from_millis(10),
        settle: Duration::from_millis(10),
        retry: Duration::from_millis(1),
        checks: vec![ConnectionCheck::device("test", address, None)],
    };
    (listener, guard)
}

async fn nothing_missing() -> host_network::Result<Vec<String>> {
    Ok(Vec::new())
}

/// A static address for `eth1`.
async fn isolation(manager: &Manager) -> Change {
    let profile = manager.profile("Wired connection 1").await.unwrap();
    let mut settings = profile.settings.clone();
    settings.isolate("eth1", cidr("192.0.2.2/24")).unwrap();
    Change::Update {
        profile: Box::new(profile),
        settings,
        storage: Storage::Disk,
    }
}

fn addition() -> Change {
    let mut settings = Settings::ethernet("new", "eth1").unwrap();
    settings.isolate("eth1", cidr("198.51.100.2/24")).unwrap();
    Change::Add {
        settings,
        interface: "eth1".to_owned(),
        storage: Storage::Disk,
    }
}

/// Everything that a change could have changed.
fn fingerprint(fake: &Fake) -> String {
    let state = fake.state();
    let profiles: Vec<_> = state
        .profiles
        .iter()
        .map(|profile| (&profile.settings, profile.in_memory))
        .collect();
    let devices: Vec<_> = state
        .devices
        .iter()
        .map(|device| (&device.interface, &device.active, &device.applied))
        .collect();
    format!("{profiles:?} {devices:?}")
}

#[track_caller]
fn assert_undone(result: Guarded) -> UndoReason {
    let Guarded::Undone {
        reason, outcome, ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert_eq!(outcome, Ok(()));
    reason
}

#[tokio::test]
async fn a_good_change_is_kept() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await
        .unwrap();
    let Guarded::Kept(done, report) = result else {
        panic!("{result:?}");
    };
    assert_eq!(done.applied, Applied::Reapplied);
    assert!(done.diffs.iter().any(|diff| diff.name == "ipv4.addresses"));
    assert_eq!(report.watched, ["test"]);
    assert_eq!(fake.applied("eth1").addresses(), [cidr("192.0.2.2/24")]);
}

#[tokio::test]
async fn a_change_that_breaks_the_connection_is_undone() {
    for add in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let before = fingerprint(&fake);
        let (listener, guard) = guard().await;
        let change = if add {
            addition()
        } else {
            isolation(&manager).await
        };
        let mut listener = Some(listener);
        let result = manager
            .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
                if text.starts_with("changed") {
                    listener.take();
                }
            })
            .await
            .unwrap();
        let reason = assert_undone(result);
        assert!(
            matches!(reason, UndoReason::ConnectionFailed(_)),
            "{reason}"
        );
        assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
        assert!(fake.calls().len() >= 4, "{:?}", fake.calls());
    }
}

#[tokio::test]
async fn a_change_without_effect_is_undone() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let missing = async || Ok(vec!["there is no address".to_owned()]);
    let result = manager
        .change_guarded(&change, &guard, missing, pending(), |_| {})
        .await
        .unwrap();
    let reason = assert_undone(result);
    assert_eq!(
        reason,
        UndoReason::NoEffect("there is no address".to_owned())
    );
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn an_effect_that_does_not_last_is_noticed() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let asked = RefCell::new(0);
    let effect = async || {
        *asked.borrow_mut() += 1;
        let missing = (*asked.borrow() > 1).then(|| "it is gone".to_owned());
        Ok(missing.into_iter().collect())
    };
    let result = manager
        .change_guarded(&change, &guard, effect, pending(), |_| {})
        .await
        .unwrap();
    assert!(matches!(assert_undone(result), UndoReason::NoEffect(_)));
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn an_adapter_that_does_not_come_up_gets_its_old_profile_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().unusable.push("new".to_owned());
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let result = manager
        .change_guarded(&addition(), &guard, nothing_missing, pending(), |_| {})
        .await
        .unwrap();
    let reason = assert_undone(result);
    assert!(
        reason.to_string().contains("no address could be had"),
        "{reason}"
    );
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(
        fake.calls(),
        [
            "add new",
            "activate new on eth1",
            "activate Wired connection 1 on eth1",
            "delete new"
        ]
    );
}

#[tokio::test]
async fn settings_that_are_not_stored_are_noticed() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().forgotten.push(("ipv4", "never-default"));
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await
        .unwrap();
    let reason = assert_undone(result);
    assert!(
        reason
            .to_string()
            .contains("ipv4.never-default is nothing and not yes"),
        "{reason}"
    );
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn a_refused_change_changes_nothing() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().denied.push("Update2");
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await
        .unwrap();
    assert!(matches!(assert_undone(result), UndoReason::ChangeFailed(_)));
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(fake.calls(), [""; 0]);
}

#[tokio::test]
async fn undoing_is_tried_until_it_works() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let missing = async || {
        fake.state().failing.insert("Update2", 3);
        Ok(vec!["everything".to_owned()])
    };
    let mut retries = 0;
    let result = manager
        .change_guarded(&change, &guard, missing, pending(), |text| {
            retries += usize::from(text.starts_with("cannot undo it yet"));
        })
        .await
        .unwrap();
    assert_undone(result);
    assert_eq!(retries, 3);
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn a_guard_that_is_stopped_undoes_the_change() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let (_listener, mut guard) = guard().await;
    guard.hold = Duration::from_secs(600);
    let change = isolation(&manager).await;
    let stop = tokio::time::sleep(Duration::from_millis(100));
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, stop, |_| {})
        .await
        .unwrap();
    assert_eq!(assert_undone(result), UndoReason::Stopped);
    assert_eq!(fingerprint(&fake), before);
    assert!(fake.calls().contains(&"reapply eth1".to_owned()));
}

#[tokio::test]
async fn a_guard_that_is_stopped_early_does_nothing() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, ready(()), |_| {})
        .await
        .unwrap();
    assert_eq!(assert_undone(result), UndoReason::Stopped);
    assert_eq!(fake.calls(), [""; 0]);
}

#[tokio::test]
async fn nothing_is_changed_without_a_connection() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (listener, guard) = guard().await;
    drop(listener);
    let change = isolation(&manager).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await;
    assert!(result.unwrap_err().to_string().contains("nothing works"));
    assert_eq!(fake.calls(), [""; 0]);
}

#[tokio::test]
async fn a_profile_that_somebody_else_changed_is_left_alone() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let profile = manager.profile("Wired connection 1").await.unwrap();
    manager
        .update(&profile, &profile.settings, Storage::Disk)
        .await
        .unwrap();
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await;
    assert!(result.unwrap_err().to_string().contains("somebody else"));
    assert_eq!(fake.calls(), ["update Wired connection 1"]);
}

#[tokio::test]
async fn an_adapter_that_goes_down_comes_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let (listener, guard) = guard().await;
    let change = Change::Disconnect {
        interface: "wlan0".to_owned(),
    };
    let mut listener = Some(listener);
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
            if text.starts_with("changed") {
                listener.take();
            }
        })
        .await
        .unwrap();
    assert_undone(result);
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(fake.calls(), ["disconnect wlan0", "activate home on wlan0"]);
}

async fn plan(fake: &Fake, port: &Port) -> Plan {
    let manager = fake.manager().await;
    let devices = manager.devices().await.unwrap();
    let device = devices
        .iter()
        .find(|device| device.interface == port.interface);
    let applied = match device {
        Some(_) => Some(manager.applied(&port.interface).await.unwrap().0),
        None => None,
    };
    let profiles = manager.profiles().await.unwrap();
    port.plan(device, &profiles, applied.as_ref()).unwrap()
}

fn port(interface: &str) -> Port {
    Port {
        role: "eth-main".to_owned(),
        interface: interface.to_owned(),
        address: cidr("192.0.2.2/24"),
        leads_to: None,
        device: None,
    }
}

#[tokio::test]
async fn ports_are_set_up_once() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth1");
    let Plan::Update {
        profile,
        settings,
        diffs,
    } = plan(&fake, &port).await
    else {
        panic!("eth1 has a profile");
    };
    assert!(diffs.iter().any(|diff| diff.name == "ipv4.method"));
    let change = Change::Update {
        profile,
        settings,
        storage: Storage::Disk,
    };
    manager.change(&change).await.unwrap();
    assert_eq!(plan(&fake, &port).await, Plan::Nothing);
    // Somebody changes the adapter, but not the profile.
    let (mut settings, version) = manager.applied("eth1").await.unwrap();
    settings.set("ipv6.method", "link-local").unwrap();
    manager
        .reapply_with("eth1", &settings, version)
        .await
        .unwrap();
    let Plan::Apply { profile, diffs } = plan(&fake, &port).await else {
        panic!("the profile is right");
    };
    assert_eq!(diffs[0].name, "ipv6.method");
    let interface = "eth1".to_owned();
    manager
        .change(&Change::Activate { profile, interface })
        .await
        .unwrap();
    assert_eq!(plan(&fake, &port).await, Plan::Nothing);
}

#[tokio::test]
async fn ports_without_a_profile_get_one() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth2");
    let Plan::Add(settings) = plan(&fake, &port).await else {
        panic!("eth2 has no profile");
    };
    let change = Change::Add {
        settings,
        interface: "eth2".to_owned(),
        storage: Storage::Disk,
    };
    manager.change(&change).await.unwrap();
    assert_eq!(fake.active("eth2").as_deref(), Some("eth-main"));
    assert_eq!(plan(&fake, &port).await, Plan::Nothing);
    assert_eq!(plan(&fake, &self::port("eth7")).await, Plan::NoAdapter);
}

/// Makes all changes that lead back to a snapshot.
async fn restore(manager: &Manager, snapshot: &Snapshot) -> Vec<String> {
    for _ in 0..10 {
        let (changes, problems) = snapshot.plan(manager).await.unwrap();
        let Some(change) = changes.first() else {
            return problems;
        };
        manager.change(change).await.unwrap();
    }
    panic!("restoring does not end");
}

#[tokio::test]
async fn snapshots_are_restored() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let snapshot = Snapshot::take(&manager).await.unwrap();
    assert!(
        !serde_json::to_string(&snapshot)
            .unwrap()
            .contains("the password")
    );

    manager.change(&isolation(&manager).await).await.unwrap();
    let eth2 = support::automatic("another", "eth2");
    let change = Change::Add {
        settings: eth2,
        interface: "eth2".to_owned(),
        storage: Storage::Disk,
    };
    manager.change(&change).await.unwrap();
    manager.disconnect("wlan0").await.unwrap();
    let now = Snapshot::take(&manager).await.unwrap();
    assert_eq!(snapshot.diff(&now).len(), 4, "{:?}", snapshot.diff(&now));

    assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
    let now = Snapshot::take(&manager).await.unwrap();
    // The new profile is still there, but not in use.
    assert_eq!(snapshot.diff(&now).len(), 1, "{:?}", snapshot.diff(&now));
    let another = manager.profile("another").await.unwrap();
    manager.delete(&another).await.unwrap();
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn deleted_profiles_are_restored_unless_they_had_a_password() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let snapshot = Snapshot::take(&manager).await.unwrap();
    for name in ["home", "Wired connection 1"] {
        let profile = manager.profile(name).await.unwrap();
        manager.delete(&profile).await.unwrap();
    }
    let problems = restore(&manager, &snapshot).await;
    assert_eq!(problems, ["\"home\" was deleted, and its password with it"]);
    assert_eq!(fake.active("eth1").as_deref(), Some("Wired connection 1"));
}
