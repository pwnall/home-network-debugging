//! Guarded changes against a fake NetworkManager.

mod support;

use std::cell::{Cell, RefCell};
use std::future::{pending, ready};
use std::time::Duration;

use connection_check::ConnectionCheck;
use host_network::effect::Expectation;
use host_network::guard::{Done, UndoReason};
use host_network::manager::{Applied, Storage};
use host_network::{Change, Guard, Guarded, Manager, Settings};
use support::{Fake, cidr};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn guard() -> (TcpListener, Guard) {
    let listener = support::listener().await;
    let address = listener.local_addr().unwrap();
    let guard = Guard {
        hold: Duration::from_millis(20),
        grace: Duration::from_millis(10),
        settle: Duration::from_millis(10),
        retry: Duration::from_millis(1),
        give_up: Duration::from_secs(60),
        checks: vec![ConnectionCheck::device("test", address, None)],
        required: Vec::new(),
    };
    (listener, guard)
}

async fn nothing_missing() -> host_network::Result<Vec<String>> {
    Ok(Vec::new())
}

/// Other settings for a profile. Where they are stored does not change.
async fn update(manager: &Manager, id: &str, assignments: &[(&str, &str)]) -> Change {
    let profile = manager.profile(id).await.unwrap();
    let mut settings = profile.settings.clone();
    for (name, value) in assignments {
        settings.set(name, value).unwrap();
    }
    Change::Update {
        profile: Box::new(profile),
        settings,
        storage: Storage::Keep,
        activate_on: None,
    }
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
        activate_on: None,
    }
}

fn addition_for(interface: &str) -> Change {
    let mut settings = Settings::ethernet("new", interface).unwrap();
    settings
        .isolate(interface, cidr("198.51.100.2/24"))
        .unwrap();
    Change::Add {
        settings,
        storage: Storage::Disk,
        activate_on: Some(interface.to_owned()),
    }
}

fn addition() -> Change {
    addition_for("eth1")
}

async fn activation(manager: &Manager, id: &str, interface: &str) -> Change {
    Change::Activate {
        profile: Box::new(manager.profile(id).await.unwrap()),
        interface: interface.to_owned(),
    }
}

fn disconnection(interface: &str) -> Change {
    Change::Disconnect {
        interface: interface.to_owned(),
        autoconnect: false,
    }
}

/// Other settings for an adapter, for a while.
async fn reapplication(manager: &Manager, interface: &str, name: &str, value: &str) -> Change {
    let (mut settings, version) = manager.applied(interface).await.unwrap();
    settings.set(name, value).unwrap();
    Change::Reapply {
        interface: interface.to_owned(),
        settings,
        version,
    }
}

/// Everything that a change could have changed.
fn fingerprint(fake: &Fake) -> String {
    let state = fake.state();
    let profiles: Vec<_> = state
        .profiles
        .iter()
        .map(|profile| (&profile.settings, profile.in_memory, &profile.disk))
        .collect();
    let rewrites = state.netplan_rewrites;
    format!("{profiles:?} {} {rewrites}", adapters(&state))
}

/// What adapters use.
fn adapters(state: &support::State) -> String {
    let devices: Vec<_> = state
        .devices
        .iter()
        .map(|device| {
            (
                &device.interface,
                &device.active,
                &device.applied,
                device.autoconnect,
            )
        })
        .collect();
    format!("{devices:?}")
}

#[track_caller]
fn assert_undone(result: Guarded) -> UndoReason {
    let (reason, outcome) = undone(result);
    assert_eq!(outcome, Ok(()));
    reason
}

#[track_caller]
fn undone(result: Guarded) -> (UndoReason, Result<(), String>) {
    let Guarded::Undone {
        reason, outcome, ..
    } = result
    else {
        panic!("{result:?}");
    };
    (reason, outcome)
}

#[track_caller]
fn kept(result: Guarded) -> Done {
    let Guarded::Kept(done, _) = result else {
        panic!("{result:?}");
    };
    done
}

/// Makes a change that nothing speaks against.
async fn good(manager: &Manager, change: &Change) -> Guarded {
    let (_listener, guard) = guard().await;
    manager
        .change_guarded(change, &guard, nothing_missing, pending(), |_| {})
        .await
        .unwrap()
}

/// Makes a change that cuts the connection. Something else happens `meanwhile`.
async fn bad_for(
    manager: &Manager,
    change: &Change,
    give_up: Duration,
    mut meanwhile: impl FnMut(),
) -> (UndoReason, Result<(), String>) {
    let (listener, mut guard) = guard().await;
    guard.give_up = give_up;
    let mut listener = Some(listener);
    let result = manager
        .change_guarded(change, &guard, nothing_missing, pending(), |text| {
            if text.starts_with("changed") {
                listener.take();
                meanwhile();
            }
        })
        .await
        .unwrap();
    undone(result)
}

/// Makes a change that cuts the connection, and is undone completely.
async fn bad(manager: &Manager, change: &Change) -> UndoReason {
    let (reason, outcome) = bad_for(manager, change, Duration::from_secs(60), || {}).await;
    assert_eq!(outcome, Ok(()));
    reason
}

#[tokio::test]
async fn a_good_change_is_kept() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let change = isolation(&manager).await;
    let result = good(&manager, &change).await;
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
        let change = if add {
            addition()
        } else {
            isolation(&manager).await
        };
        let reason = bad(&manager, &change).await;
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
    let asked = Cell::new(0);
    let effect = async || {
        asked.set(asked.get() + 1);
        let missing = (asked.get() > 1).then(|| "it is gone".to_owned());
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
async fn an_effect_can_be_missing_for_a_moment() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_listener, mut guard) = guard().await;
    guard.grace = Duration::from_secs(60);
    guard.settle = Duration::from_secs(60);
    let change = isolation(&manager).await;
    let asked = Cell::new(0);
    // The second time is the last look.
    let effect = async || {
        asked.set(asked.get() + 1);
        let missing = (asked.get() == 2).then(|| "it is gone".to_owned());
        Ok(missing.into_iter().collect())
    };
    let result = manager
        .change_guarded(&change, &guard, effect, pending(), |_| {})
        .await
        .unwrap();
    kept(result);
    assert_eq!(asked.get(), 3);
}

#[tokio::test]
async fn an_effect_can_take_any_time() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_listener, mut guard) = guard().await;
    guard.settle = Duration::MAX;
    let change = isolation(&manager).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await
        .unwrap();
    kept(result);
}

#[tokio::test]
async fn a_profile_that_is_used_without_effect_is_used_anew() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_listener, guard) = guard().await;
    let change = activation(&manager, "Wired connection 1", "eth1").await;
    let activate = "activate Wired connection 1 on eth1".to_owned();
    let effect = async || {
        let there = fake.calls().contains(&activate);
        Ok(if there {
            Vec::new()
        } else {
            vec!["a default route that others made".to_owned()]
        })
    };
    let result = manager
        .change_guarded(&change, &guard, effect, pending(), |_| {})
        .await
        .unwrap();
    assert_eq!(kept(result).applied, Applied::Reactivated);
    assert_eq!(fake.calls(), ["reapply eth1", activate.as_str()]);
}

#[tokio::test]
async fn an_adapter_that_does_not_come_up_gets_its_old_profile_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().unusable.push("new".to_owned());
    let before = fingerprint(&fake);
    let reason = assert_undone(good(&manager, &addition()).await);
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
    let change = isolation(&manager).await;
    let reason = assert_undone(good(&manager, &change).await);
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
    let change = isolation(&manager).await;
    let reason = assert_undone(good(&manager, &change).await);
    assert!(matches!(reason, UndoReason::ChangeFailed(_)));
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(fake.calls(), [""; 0]);
}

/// Makes a change that nothing speaks against, while somebody else does something as soon as a method is called,
/// and before it is carried out.
async fn good_while(
    fake: &Fake,
    manager: &Manager,
    change: &Change,
    method: &'static str,
    meanwhile: impl FnOnce(),
) -> Guarded {
    fake.state().slow.insert(method, Duration::from_millis(200));
    let called = when_called(fake, method);
    let others = async {
        called.await;
        meanwhile();
    };
    let (_listener, guard) = guard().await;
    let changed = manager.change_guarded(change, &guard, nothing_missing, pending(), |_| {});
    tokio::join!(changed, others).0.unwrap()
}

#[tokio::test]
async fn a_refused_change_does_not_undo_what_somebody_else_did() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let change = update(
        &manager,
        "Wired connection 1",
        &[("ipv6.method", "disabled")],
    )
    .await;
    let result = good_while(&fake, &manager, &change, "Update2", || {
        let mut state = fake.state();
        let profile = state.named("Wired connection 1");
        let settings = &mut profile.settings;
        settings.set("ipv6.method", "link-local").unwrap();
        profile.version += 1;
    })
    .await;
    let reason = assert_undone(result).to_string();
    assert!(reason.contains("somebody else"), "{reason}");
    let now = fake.settings("Wired connection 1").unwrap();
    let method = now.get("ipv6.method").unwrap();
    assert_eq!(method.as_deref(), Some("link-local"));
    assert_eq!(fake.calls(), [""; 0]);
}

#[tokio::test]
async fn a_profile_that_is_there_is_neither_added_nor_deleted() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_listener, guard) = guard().await;
    let there = fake.settings("Wired connection 1").unwrap();
    let change = |settings: Settings| Change::Add {
        settings,
        storage: Storage::Disk,
        activate_on: None,
    };
    let nameless = support::without(&there, "connection", "uuid");
    for (settings, wanted) in [
        (there.clone(), "which is there already"),
        (nameless, "needs a UUID"),
    ] {
        let result = manager
            .change_guarded(
                &change(settings),
                &guard,
                nothing_missing,
                pending(),
                |_| {},
            )
            .await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains(wanted), "{error}");
    }

    // It comes back before it is added again.
    let spare = support::automatic("spare", "eth2");
    let result = good_while(
        &fake,
        &manager,
        &change(spare.clone()),
        "AddConnection2",
        || fake.store(spare),
    )
    .await;
    let reason = assert_undone(result).to_string();
    assert!(reason.contains("UUID already exists"), "{reason}");
    assert!(fake.settings("spare").is_some());
    assert_eq!(fake.calls(), [""; 0]);
}

#[tokio::test]
async fn undoing_is_tried_until_it_works() {
    // The second one needs that the settings are put back first. After that, nothing about the profile says
    // that the adapter still has the others.
    for failing in [&["Update2"][..], &["Reapply", "ActivateConnection"]] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let before = fingerprint(&fake);
        let (_listener, guard) = guard().await;
        let change = isolation(&manager).await;
        let asked = Cell::new(false);
        let missing = async || {
            if !asked.replace(true) {
                for method in failing {
                    fake.state().failing.insert(method, 3);
                }
            }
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
        assert_eq!(retries, 3, "{failing:?}");
        assert_eq!(fingerprint(&fake), before, "{failing:?}");
    }
}

#[tokio::test]
async fn a_guard_that_is_stopped_undoes_the_change() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let (_listener, mut guard) = guard().await;
    guard.hold = Duration::from_secs(600);
    let change = isolation(&manager).await;
    let (sender, receiver) = oneshot::channel();
    let mut sender = Some(sender);
    let stop = async { receiver.await.unwrap() };
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, stop, |text| {
            if text.starts_with("changed") {
                sender.take().unwrap().send(()).unwrap();
            }
        })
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

/// Fires when a method is called, before it is carried out.
fn when_called(fake: &Fake, method: &'static str) -> impl Future<Output = ()> {
    let (sender, receiver) = oneshot::channel();
    let mut sender = Some(sender);
    fake.state().hook = Some(Box::new(move |called| {
        if called == method
            && let Some(sender) = sender.take()
        {
            let _ = sender.send(());
        }
    }));
    async { receiver.await.unwrap() }
}

#[tokio::test]
async fn a_guard_that_is_stopped_does_not_go_on() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let change = isolation(&manager).await;
    let stop = when_called(&fake, "Update2");
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, stop, |_| {})
        .await
        .unwrap();
    assert_eq!(assert_undone(result), UndoReason::Stopped);
    assert_eq!(fingerprint(&fake), before);
    let update = "update Wired connection 1";
    assert_eq!(fake.calls(), [update, update]);
}

#[tokio::test]
async fn requests_are_not_given_up() {
    // Other requests overtake those that wait for polkit.
    let delay = Duration::from_millis(300);
    for method in ["ActivateConnection", "Disconnect", "Reapply"] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("another", "eth1"));
        let before = fingerprint(&fake);
        let change = match method {
            "ActivateConnection" => activation(&manager, "another", "eth1").await,
            "Disconnect" => disconnection("wlan0"),
            _ => reapplication(&manager, "eth1", "ipv6.method", "link-local").await,
        };
        let (_listener, guard) = guard().await;
        fake.state().slow.insert(method, delay);
        let stop = when_called(&fake, method);
        let result = manager
            .change_guarded(&change, &guard, nothing_missing, stop, |_| {})
            .await
            .unwrap();
        assert_eq!(assert_undone(result), UndoReason::Stopped);
        // Nothing is still on its way.
        tokio::time::sleep(delay * 2).await;
        assert_eq!(fingerprint(&fake), before, "{method}");
        assert!(fake.calls().len() >= 2, "{method}: {:?}", fake.calls());
    }
}

/// A request that is not answered, and carried out after the first look.
async fn make_without_answer(method: &'static str) {
    let fake = Fake::new();
    let manager = fake.impatient_manager(Duration::from_secs(5)).await;
    let before = fingerprint(&fake);
    let change = match method {
        "Update2" => isolation(&manager).await,
        "AddConnection2" => addition(),
        _ => reapplication(&manager, "eth1", "ipv6.method", "link-local").await,
    };
    // Longer than the first look takes, and not as long as all of them.
    fake.state().silent.insert(method, 8);
    let (_listener, guard) = guard().await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await
        .unwrap();
    let reason = assert_undone(result);
    assert!(reason.to_string().contains("timed out"), "{reason}");
    assert_eq!(fingerprint(&fake), before, "{method}");
    assert!(fake.calls().len() >= 2, "{method}: {:?}", fake.calls());
}

#[tokio::test]
async fn an_update_without_an_answer_is_undone_later() {
    make_without_answer("Update2").await;
}

#[tokio::test]
async fn an_addition_without_an_answer_is_undone_later() {
    make_without_answer("AddConnection2").await;
}

#[tokio::test]
async fn a_reapplication_without_an_answer_is_undone_later() {
    make_without_answer("Reapply").await;
}

#[tokio::test]
async fn a_lost_answer_is_no_refusal() {
    // Something else was brought to the adapter for a while, and the profile's settings arrive late.
    let fake = Fake::new();
    let manager = fake.impatient_manager(Duration::from_secs(5)).await;
    let temporary = reapplication(&manager, "eth1", "ipv6.method", "link-local").await;
    manager.change(&temporary).await.unwrap();
    let before = fingerprint(&fake);
    let change = isolation(&manager).await;
    fake.state().silent.insert("Reapply", 8);
    let reason = assert_undone(good(&manager, &change).await).to_string();
    assert!(reason.contains("timed out"), "{reason}");
    assert_eq!(fingerprint(&fake), before);
    let calls = fake.calls();
    assert!(
        !calls.iter().any(|call| call.starts_with("activate")),
        "{calls:?}"
    );
}

#[tokio::test]
async fn missing_rights_do_not_take_an_adapter_down() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().denied.push("Reapply");
    let before = fingerprint(&fake);
    let change = isolation(&manager).await;
    let reason = assert_undone(good(&manager, &change).await).to_string();
    assert!(reason.contains("does not let this user"), "{reason}");
    assert_eq!(fingerprint(&fake), before);
    let update = "update Wired connection 1";
    assert_eq!(fake.calls(), [update, update]);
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
async fn what_worked_before_has_to_work_again() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (listener, mut guard) = guard().await;
    let other = support::listener().await;
    let address = other.local_addr().unwrap();
    let check = ConnectionCheck::device("other", address, None);
    guard.checks.push(check);
    let change = isolation(&manager).await;
    let make = async |guard: &Guard| {
        let result = manager
            .change_guarded(&change, guard, nothing_missing, pending(), |_| {})
            .await;
        result.unwrap()
    };
    drop(other);
    guard.required = vec!["other".to_owned()];
    let reason = assert_undone(make(&guard).await);
    let UndoReason::NotReady(why) = &reason else {
        panic!("{reason}");
    };
    assert!(why.starts_with("other worked before"), "{why}");
    assert_eq!(fake.calls(), [""; 0]);

    // It takes a while.
    guard.grace = Duration::from_secs(60);
    let back = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        TcpListener::bind(address).await.unwrap()
    };
    let (result, _other) = tokio::join!(make(&guard), back);
    let Guarded::Kept(_, report) = result else {
        panic!("{result:?}");
    };
    assert_eq!(report.watched, ["test", "other"]);
    drop(listener);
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
async fn what_somebody_else_changed_meanwhile_stays() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut wanted = fake.settings("Wired connection 1").unwrap();
    wanted.set("ethernet.mtu", "1400").unwrap();
    let change = isolation(&manager).await;
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        let mut state = fake.state();
        let profile = state.named("Wired connection 1");
        profile.settings.set("ethernet.mtu", "1400").unwrap();
        profile.version += 1;
    })
    .await;
    assert_eq!(outcome, Ok(()));
    let now = fake.settings("Wired connection 1").unwrap();
    assert_eq!(now.diff(&wanted), []);
}

#[tokio::test]
async fn an_adapter_that_goes_down_comes_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    bad(&manager, &disconnection("wlan0")).await;
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(fake.calls(), ["disconnect wlan0", "activate home on wlan0"]);
}

// Passwords

#[tokio::test]
async fn a_new_password_is_tried() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let change = update(&manager, "home", &[("wifi-security.psk", "a new one")]).await;
    let done = kept(good(&manager, &change).await);
    assert_eq!(done.applied, Applied::Reactivated);
    assert_eq!(fake.calls(), ["update home", "activate home on wlan0"]);
    assert_eq!(fake.password("home").as_deref(), Some("a new one"));
}

#[tokio::test]
async fn other_secrets_survive_a_new_password() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let other = ("802-11-wireless-security", "leap-password");
    let secret = host_network::value::Value::Text("another secret".to_owned());
    {
        let mut state = fake.state();
        let profile = state.named("home");
        profile.settings.set_raw(other.0, other.1, secret.clone());
        profile.disk = Some(profile.settings.clone());
    }
    let before = fingerprint(&fake);
    let change = update(&manager, "home", &[("wifi-security.psk", "a new one")]).await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before);
    for guarded in [true, false] {
        let change = update(&manager, "home", &[("wifi-security.psk", "a new one")]).await;
        if guarded {
            kept(good(&manager, &change).await);
        } else {
            manager.change(&change).await.unwrap();
        }
        let now = fake.settings("home").unwrap();
        assert_eq!(now.raw(other.0, other.1), Some(&secret));
        assert_eq!(fake.password("home").as_deref(), Some("a new one"));
    }
}

#[tokio::test]
async fn a_password_where_there_was_none_is_removed_again() {
    let wifi = || {
        let mut settings = Settings::wifi("new", "other network", "not used").unwrap();
        settings.set("connection.interface-name", "wlan0").unwrap();
        support::without(&settings, "802-11-wireless-security", "psk")
    };
    let mut owe = wifi();
    owe.set("wifi-security.key-mgmt", "owe").unwrap();
    let open = wifi();
    let open = support::without(&open, "802-11-wireless-security", "key-mgmt");
    let open = support::without(&open, "802-11-wireless", "security");
    for (settings, cleared) in [(owe, true), (open, false)] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(settings);
        fake.activate("new", "wlan0");
        let before = fingerprint(&fake);
        let password = [
            ("wifi-security.key-mgmt", "wpa-psk"),
            ("wifi-security.psk", "a wrong one"),
        ];
        let change = update(&manager, "new", &password).await;
        bad(&manager, &change).await;
        assert_eq!(fake.password("new"), None);
        assert_eq!(fingerprint(&fake), before);
        let clear = "clear secrets of new".to_owned();
        assert_eq!(fake.calls().contains(&clear), cleared);
    }
    // NetworkManager does not forget it.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut owe = wifi();
    owe.set("wifi-security.key-mgmt", "owe").unwrap();
    fake.store(owe);
    fake.activate("new", "wlan0");
    fake.state().denied.push("ClearSecrets");
    let change = update(&manager, "new", &[("wifi-security.psk", "a wrong one")]).await;
    let (_, outcome) = bad_for(&manager, &change, Duration::ZERO, || {}).await;
    let problem = outcome.unwrap_err();
    assert!(problem.contains("remove the secrets"), "{problem}");
}

#[tokio::test]
async fn secrets_of_other_sections_survive_a_new_password() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let secret = host_network::value::Value::Text("another secret".to_owned());
    {
        let mut state = fake.state();
        let profile = state.named("home");
        profile
            .settings
            .set_raw("802-1x", "password", secret.clone());
        profile.disk = Some(profile.settings.clone());
    }
    fake.activate("home", "wlan0");
    let before = fingerprint(&fake);
    let password = [("wifi-security.psk", "a new one")];
    bad(&manager, &update(&manager, "home", &password).await).await;
    assert_eq!(fingerprint(&fake), before);
    kept(good(&manager, &update(&manager, "home", &password).await).await);
    let now = fake.settings("home").unwrap();
    assert_eq!(now.raw("802-1x", "password"), Some(&secret));
    assert_eq!(fake.password("home").as_deref(), Some("a new one"));
}

#[tokio::test]
async fn a_wrong_password_is_taken_back() {
    // With another change, and alone. The settings that NetworkManager sends do not show the difference.
    for other in [&[][..], &[("ipv6.method", "link-local")]] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let before = fingerprint(&fake);
        let password = [("wifi-security.psk", "a wrong one")];
        let change = update(&manager, "home", &[&password[..], other].concat()).await;
        bad(&manager, &change).await;
        assert_eq!(fake.password("home").as_deref(), Some("the password"));
        assert_eq!(fingerprint(&fake), before);
        // The old one has to work, too.
        let calls = fake.calls();
        let activate = "activate home on wlan0";
        let update = "update home";
        assert_eq!(calls, [update, activate, update, activate]);
    }
}

#[tokio::test]
async fn a_password_that_does_not_work_is_taken_back() {
    // The adapter is still trying the wrong one, which nothing but the password shows.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let change = update(&manager, "home", &[("wifi-security.psk", "a wrong one")]).await;
    let (listener, guard) = guard().await;
    let stop = async {
        when_called(&fake, "ActivateConnection").await;
        while fake.calls().len() < 2 {
            tokio::task::yield_now().await;
        }
        fake.state().device("wlan0").polls_left = u32::MAX;
    };
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, stop, |_| {})
        .await
        .unwrap();
    assert_eq!(assert_undone(result), UndoReason::Stopped);
    assert_eq!(fingerprint(&fake), before);
    drop(listener);
}

#[tokio::test]
async fn a_password_that_is_refused_is_taken_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let change = update(&manager, "home", &[("wifi-security.psk", "a wrong one")]).await;
    fake.state().failing.insert("ActivateConnection", 1);
    let reason = assert_undone(good(&manager, &change).await);
    assert!(matches!(reason, UndoReason::ChangeFailed(_)), "{reason}");
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn a_password_that_could_not_be_put_back_is_not_changed() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().denied.push("GetSecrets");
    let (_listener, guard) = guard().await;
    let change = update(&manager, "home", &[("wifi-security.psk", "a new one")]).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("could not be put back"), "{error}");
    assert_eq!(fake.calls(), [""; 0]);
    // Other changes do not need it.
    let change = update(&manager, "home", &[("ipv6.method", "link-local")]).await;
    kept(good(&manager, &change).await);

    // It may be in a user's keyring, and not with NetworkManager.
    let fake = Fake::new();
    let manager = fake.manager().await;
    {
        let mut state = fake.state();
        let home = state.named("home");
        home.settings.remove_secrets();
        assert!(!home.settings.has_secrets());
    }
    let change = update(&manager, "home", &[("wifi-security.psk", "a new one")]).await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await;
    let error = result.unwrap_err().to_string();
    assert!(error.contains("does not have them"), "{error}");
    assert_eq!(fake.calls(), [""; 0]);
}

// What the adapter had

#[tokio::test]
async fn settings_that_are_not_those_of_the_profile_come_back() {
    // `apply` and `use` bring the profile's settings to the adapter. The others may have been what works.
    let updating = [("ipv4.method", "link-local")];
    for update_profile in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let temporary = reapplication(&manager, "eth1", "ipv6.method", "link-local").await;
        manager.change(&temporary).await.unwrap();
        let before = fingerprint(&fake);
        let change = match update_profile {
            true => update(&manager, "Wired connection 1", &updating).await,
            false => activation(&manager, "Wired connection 1", "eth1").await,
        };
        bad(&manager, &change).await;
        assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
    }
}

#[tokio::test]
async fn settings_come_back_that_need_the_adapter_to_go_down() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let temporary = reapplication(&manager, "wlan0", "ipv6.method", "link-local").await;
    manager.change(&temporary).await.unwrap();
    let before = fingerprint(&fake);
    let change = update(&manager, "home", &[("wifi.powersave", "disable")]).await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
}

#[tokio::test]
async fn settings_for_a_while_are_undone_like_others() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let change = reapplication(&manager, "eth1", "ipv6.method", "link-local").await;
    let done = kept(good(&manager, &change).await);
    assert_eq!(done.applied, Applied::Reapplied);
    let applied = fake.applied("eth1").get("ipv6.method").unwrap();
    assert_eq!(applied.as_deref(), Some("link-local"));

    let change = reapplication(&manager, "eth1", "ipv6.method", "auto").await;
    kept(good(&manager, &change).await);
    assert_eq!(fingerprint(&fake), before);

    let change = reapplication(&manager, "eth1", "ipv6.method", "disabled").await;
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        fake.state().failing.insert("Reapply", 1);
        fake.state().failing.insert("ActivateConnection", 1);
    })
    .await;
    assert_eq!(outcome, Ok(()));
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn settings_that_cannot_be_had_for_a_while_are_noticed() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let change = reapplication(&manager, "eth1", "connection.autoconnect", "no").await;
    let reason = assert_undone(good(&manager, &change).await);
    assert!(
        reason
            .to_string()
            .contains("connection.autoconnect is nothing and not no"),
        "{reason}"
    );
    let change = reapplication(&manager, "wlan0", "wifi.powersave", "disable").await;
    let reason = assert_undone(good(&manager, &change).await);
    assert!(reason.to_string().contains("Can't reapply"), "{reason}");
    assert_eq!(fingerprint(&fake), before);

    // Somebody else changed the adapter after its settings were read.
    let first = reapplication(&manager, "eth1", "ipv6.method", "link-local").await;
    let second = reapplication(&manager, "eth1", "ipv6.method", "disabled").await;
    kept(good(&manager, &first).await);
    let reason = assert_undone(good(&manager, &second).await);
    assert!(reason.to_string().contains("in the meantime"), "{reason}");
    let applied = fake.applied("eth1").get("ipv6.method").unwrap();
    assert_eq!(applied.as_deref(), Some("link-local"));

    let (_listener, guard) = guard().await;
    let change = reapplication(&manager, "wlan0", "wifi-security.psk", "a new one").await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |_| {})
        .await;
    assert!(result.unwrap_err().to_string().contains("a secret"));
    assert!(manager.change(&change).await.is_err());
}

#[tokio::test]
async fn adapters_get_their_settings_back_even_if_profiles_do_not() {
    // Like after a logout: NetworkManager still lets this user change adapters, but not profiles.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = adapters(&fake.state());
    let change = isolation(&manager).await;
    let (_, outcome) = bad_for(&manager, &change, Duration::ZERO, || {
        fake.state().denied.push("Update2");
    })
    .await;
    let problem = outcome.unwrap_err();
    assert!(problem.contains("does not let this user"), "{problem}");
    assert_eq!(adapters(&fake.state()), before);
}

#[tokio::test]
async fn adapters_do_not_come_up_with_settings_that_are_not_put_back_yet() {
    // Both need the adapter to go down. In the second case, NetworkManager did that by itself.
    for down in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let before = fingerprint(&fake);
        let change = update(&manager, "home", &[("wifi.powersave", "disable")]).await;
        let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
            let mut state = fake.state();
            state.failing.insert("Update2", 3);
            if down {
                let device = state.device("wlan0");
                (device.active, device.applied) = (None, Settings::new());
            }
        })
        .await;
        assert_eq!(outcome, Ok(()));
        assert_eq!(fingerprint(&fake), before);
        let (update, activate) = ("update home", "activate home on wlan0");
        // NetworkManager may be faster.
        let last = if down {
            "(use home on wlan0)"
        } else {
            activate
        };
        assert_eq!(fake.calls(), [update, activate, update, last]);
    }
}

#[tokio::test]
async fn an_adapter_that_is_coming_up_is_waited_for() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let mut waited = 0;
    let (listener, guard) = guard().await;
    let mut listener = Some(listener);
    let result = manager
        .change_guarded(
            &disconnection("wlan0"),
            &guard,
            nothing_missing,
            pending(),
            |text| {
                if text.starts_with("changed") {
                    listener.take();
                    // Somebody else was faster.
                    fake.activate("home", "wlan0");
                    let mut state = fake.state();
                    let device = state.device("wlan0");
                    (device.polls_left, device.autoconnect) = (20, true);
                }
                waited += usize::from(text.contains("wlan0 is not up yet"));
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        assert_undone(result),
        UndoReason::ConnectionFailed(_)
    ));
    assert!(waited > 0);
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(fake.calls(), ["disconnect wlan0"]);
}

// Where profiles are stored

#[tokio::test]
async fn a_profile_that_somebody_stored_on_disk_is_reported() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().named("Wired connection 1").in_memory = true;
    let change = update(&manager, "Wired connection 1", &[("ethernet.mtu", "1400")]).await;
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        let mut state = fake.state();
        let profile = state.named("Wired connection 1");
        profile.in_memory = false;
        profile.version += 1;
    })
    .await;
    assert_eq!(
        outcome.unwrap_err(),
        "the profile \"Wired connection 1\" is on disk now"
    );
}

#[tokio::test]
async fn an_undone_profile_is_stored_by_the_next_change() {
    // It is not marked as made by NetworkManager any more, and still lost at a restart.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.make_generated("Wired connection 1");
    let set = async || {
        let name = "Wired connection 1";
        let mut change = update(&manager, name, &[("ethernet.mtu", "1400")]).await;
        if let Change::Update {
            profile, storage, ..
        } = &mut change
        {
            *storage = profile.storage();
        }
        change
    };
    bad(&manager, &set().await).await;
    assert!(fake.state().named("Wired connection 1").in_memory);
    kept(good(&manager, &set().await).await);
    let mut state = fake.state();
    let profile = state.named("Wired connection 1");
    assert!(!profile.in_memory);
    assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
}

#[tokio::test]
async fn undone_settings_do_not_stay_on_disk() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.make_generated("Wired connection 1");
    let before = fingerprint(&fake);
    let change = isolation(&manager).await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());

    fake.make_generated("Wired connection 1");
    let change = isolation(&manager).await;
    kept(good(&manager, &change).await);
    let mut state = fake.state();
    let profile = state.named("Wired connection 1");
    assert!(!profile.in_memory);
    assert_eq!(
        profile.disk.as_ref().unwrap().addresses(),
        [cidr("192.0.2.2/24")]
    );
}

#[tokio::test]
async fn what_is_added_only_gets_to_disk_at_last() {
    // Netplan rewrites all of its files if a profile is deleted there.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let settings = Settings::wifi("new", "another network", "the new password").unwrap();
    let change = Change::Add {
        settings,
        storage: Storage::Disk,
        activate_on: Some("wlan0".to_owned()),
    };
    bad_for(&manager, &change, Duration::from_secs(60), || {
        assert_eq!(fake.state().named("new").disk, None);
    })
    .await
    .1
    .unwrap();
    assert_eq!(fake.state().netplan_rewrites, 0);

    kept(good(&manager, &change).await);
    let mut state = fake.state();
    let profile = state.named("new");
    assert!(!profile.in_memory && profile.settings.has_secrets());
    assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
}

#[tokio::test]
async fn what_is_added_to_memory_stays_there() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut change = addition();
    let Change::Add { storage, .. } = &mut change else {
        panic!("{change:?}");
    };
    *storage = Storage::Memory;
    kept(good(&manager, &change).await);
    assert!(fake.state().named("new").in_memory);
    assert_eq!(fake.state().named("new").disk, None);
}

#[tokio::test]
async fn what_a_profile_in_memory_hides_is_only_replaced_at_last() {
    // Somebody changed the profile in memory. The version on disk could not be put back.
    let fake = Fake::new();
    let manager = fake.manager().await;
    {
        let mut state = fake.state();
        let profile = state.named("Wired connection 1");
        profile.in_memory = true;
        profile.settings.set("ethernet.mtu", "1400").unwrap();
    }
    fake.activate("Wired connection 1", "eth1");
    let before = fingerprint(&fake);
    let change = isolation(&manager).await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before);

    let change = isolation(&manager).await;
    kept(good(&manager, &change).await);
    let mut state = fake.state();
    let profile = state.named("Wired connection 1");
    assert!(!profile.in_memory);
    assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
    assert_eq!(profile.settings.addresses(), [cidr("192.0.2.2/24")]);
}

#[tokio::test]
async fn a_profile_that_was_moved_to_memory_goes_back_to_disk() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let mut change = isolation(&manager).await;
    let Change::Update { storage, .. } = &mut change else {
        panic!("{change:?}");
    };
    *storage = Storage::Memory;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before);
}

// Profiles that cannot be used again

#[tokio::test]
async fn a_profile_that_goes_away_by_itself_is_reported() {
    for add in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
        fake.store(support::automatic("spare", "eth2"));
        let change = match add {
            true => addition_for("eth2"),
            false => activation(&manager, "spare", "eth2").await,
        };
        let said = RefCell::new(Vec::new());
        let (listener, guard) = guard().await;
        let mut listener = Some(listener);
        let result = manager
            .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
                said.borrow_mut().push(text.to_owned());
                if text.starts_with("changed") {
                    listener.take();
                }
            })
            .await
            .unwrap();
        let (_, outcome) = undone(result);
        let problem = outcome.unwrap_err();
        assert_eq!(
            problem,
            "eth2 was not configured by NetworkManager, which cannot be put back; the profile \"made by \
             others\" that eth2 used does not exist any more"
        );
        assert_eq!(fake.active("eth2"), None);
        assert!(fake.settings("new").is_none());
        assert!(fake.state().device("eth2").autoconnect);
        let said = said.into_inner().join("\n");
        assert!(said.contains("not configured by NetworkManager"), "{said}");
    }
}

#[tokio::test]
async fn a_profile_that_was_not_up_does_not_have_to_come_up() {
    for add in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.state().device("eth1").polls_left = u32::MAX;
        fake.state().unusable.push("Wired connection 1".to_owned());
        fake.store(support::automatic("spare", "eth1"));
        let profiles = fake.state().profiles.len();
        let change = match add {
            true => addition(),
            false => activation(&manager, "spare", "eth1").await,
        };
        bad(&manager, &change).await;
        assert_eq!(fake.state().profiles.len(), profiles);
        let calls = fake.calls();
        let again = "activate Wired connection 1 on eth1".to_owned();
        let count = calls.iter().filter(|call| **call == again).count();
        assert_eq!(count, 1, "{calls:?}");
    }
}

#[tokio::test]
async fn an_undone_profile_is_not_used_again_by_itself() {
    // The old one does not come up, for example because there is no DHCP server. NetworkManager prefers the one
    // that was used last then.
    let wired = "Wired connection 1";
    for up in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("spare", "eth1"));
        if !up {
            fake.state().device("eth1").polls_left = u32::MAX;
        }
        let change = activation(&manager, "spare", "eth1").await;
        let give_up = Duration::from_millis(if up { 300 } else { 60_000 });
        let (_, outcome) = bad_for(&manager, &change, give_up, || {
            fake.state().unusable.push(wired.to_owned());
        })
        .await;
        // It was not up before either.
        assert_eq!(outcome.is_ok(), !up, "{outcome:?}");
        assert_eq!(fake.active("eth1"), None, "{:?}", fake.calls());
        let mut state = fake.state();
        assert!(state.device("eth1").autoconnect);
        // Not even later, when nobody looks any more.
        state.device("eth1").active = None;
        state.use_by_itself();
        assert_eq!(state.device("eth1").active, None);
        let calls = &state.calls;
        let count = |text: &str| calls.iter().filter(|call| *call == text).count();
        assert!(count("disconnect eth1") > 0, "{calls:?}");
        // Nor after another attempt that failed.
        assert!(count("(use spare on eth1)") <= 1, "{calls:?}");
    }
}

#[tokio::test]
async fn an_undone_profile_is_left_at_last() {
    // Whatever NetworkManager does, it must not stay.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth1"));
    let change = activation(&manager, "spare", "eth1").await;
    let (_, outcome) = bad_for(&manager, &change, Duration::ZERO, || {
        fake.state().failing.insert("ActivateConnection", 1);
    })
    .await;
    assert!(outcome.is_err());
    assert_eq!(fake.active("eth1"), None, "{:?}", fake.calls());
    assert!(fake.state().device("eth1").autoconnect);
}

#[tokio::test]
async fn adapters_are_waited_for() {
    // A switch that restarts, a USB adapter that is found again, or a NetworkManager that restarts.
    for (gone, kind) in [
        (false, "activate"),
        (true, "activate"),
        (false, "disconnect"),
        (false, "reapply"),
    ] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("spare", "eth1"));
        let before = fingerprint(&fake);
        let change = match kind {
            "activate" => activation(&manager, "spare", "eth1").await,
            "disconnect" => disconnection("eth1"),
            _ => reapplication(&manager, "eth1", "ipv6.method", "link-local").await,
        };
        let (listener, guard) = guard().await;
        let (mut listener, mut away, mut looks) = (Some(listener), None, 0);
        let result = manager
            .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
                let mut state = fake.state();
                if text.starts_with("changed") {
                    listener.take();
                    let device = state.device("eth1");
                    device.carrier = false;
                    (device.active, device.applied) = (None, Settings::new());
                    if gone {
                        away = Some(device.clone());
                        state.devices.remove(0);
                    }
                }
                looks += usize::from(text.starts_with("cannot undo it yet"));
                if looks == 8 {
                    looks += 1;
                    if let Some(device) = away.take() {
                        state.devices.insert(0, device);
                    }
                    state.device("eth1").carrier = true;
                    state.use_by_itself();
                }
            })
            .await
            .unwrap();
        assert_undone(result);
        assert_eq!(fingerprint(&fake), before, "{kind}: {:?}", fake.calls());
    }
}

#[tokio::test]
async fn adapters_without_a_link_stay_available() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let change = disconnection("eth1");
    let (_, outcome) = bad_for(&manager, &change, Duration::ZERO, || {
        fake.state().device("eth1").carrier = false;
    })
    .await;
    let problem = outcome.unwrap_err();
    assert!(problem.contains("it has no link"), "{problem}");
    assert!(fake.state().device("eth1").autoconnect);
}

#[tokio::test]
async fn one_thing_that_cannot_be_put_back_does_not_keep_the_others() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (_, outcome) = bad_for(&manager, &addition(), Duration::ZERO, || {
        fake.state().unusable.push("Wired connection 1".to_owned());
    })
    .await;
    let problem = outcome.unwrap_err();
    assert!(problem.contains("did not come up"), "{problem}");
    assert!(fake.settings("new").is_none(), "{:?}", fake.calls());
}

#[tokio::test]
async fn adapters_that_are_gone_are_reported() {
    for gone in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let (_, outcome) = bad_for(&manager, &addition(), Duration::ZERO, || {
            let mut state = fake.state();
            if gone {
                state.devices.retain(|device| device.interface != "eth1");
            } else {
                state.device("eth1").carrier = false;
            }
        })
        .await;
        let problem = outcome.unwrap_err();
        let why = match gone {
            true => "there is no such adapter",
            false => "it has no link",
        };
        assert_eq!(
            problem,
            format!("eth1 does not use \"Wired connection 1\": {why}")
        );
        assert!(fake.settings("new").is_none(), "{:?}", fake.calls());
    }
}

#[tokio::test]
async fn a_profile_that_somebody_deleted_is_reported() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let change = isolation(&manager).await;
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        let mut state = fake.state();
        state
            .profiles
            .retain(|profile| profile.settings.id() != Some("Wired connection 1"));
        let device = state.device("eth1");
        (device.active, device.applied) = (None, Settings::new());
    })
    .await;
    let problem = outcome.unwrap_err();
    assert!(problem.contains("somebody deleted"), "{problem}");
    assert_eq!(fake.active("eth1"), None);
}

// Other adapters

#[tokio::test]
async fn an_adapter_that_came_up_by_itself_is_taken_down() {
    // NetworkManager uses profiles on idle adapters right after they were changed.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    let before = fingerprint(&fake);
    let gateway = [
        ("ipv4.method", "manual"),
        ("ipv4.addresses", "192.0.2.5/24"),
        ("ipv4.gateway", "192.0.2.1"),
    ];
    let change = update(&manager, "spare", &gateway).await;
    let active = RefCell::new(None);
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        active.replace(fake.active("eth2"));
    })
    .await;
    assert_eq!(active.into_inner().as_deref(), Some("spare"));
    assert_eq!(outcome, Ok(()));
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
}

#[tokio::test]
async fn an_idle_adapter_stays_available() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    let before = fingerprint(&fake);
    let change = activation(&manager, "spare", "eth2").await;
    bad(&manager, &change).await;
    // The fingerprint has whether NetworkManager may use the adapter by itself.
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(
        fake.calls(),
        [
            "activate spare on eth2",
            "disconnect eth2",
            "autoconnect eth2 true"
        ]
    );
}

#[tokio::test]
async fn an_added_profile_that_cannot_be_deleted_is_not_used() {
    // Like after a logout: NetworkManager still lets this user change adapters, but not profiles.
    for interface in ["eth1", "eth2"] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let used = fake.active(interface);
        let change = addition_for(interface);
        let (_, outcome) = bad_for(&manager, &change, Duration::ZERO, || {
            fake.state().denied.push("Delete");
        })
        .await;
        let problem = outcome.unwrap_err();
        assert!(problem.contains("delete the profile"), "{problem}");
        assert_eq!(fake.active(interface), used, "{:?}", fake.calls());
        assert!(fake.state().device(interface).autoconnect);
    }
    // Nor if there is nothing to go back to.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
    let (_, outcome) = bad_for(&manager, &addition_for("eth2"), Duration::ZERO, || {
        fake.state().denied.push("Delete");
    })
    .await;
    assert!(outcome.is_err());
    assert_eq!(fake.active("eth2"), None, "{:?}", fake.calls());
}

#[tokio::test]
async fn an_added_profile_is_not_used_while_it_cannot_be_deleted() {
    for (interface, back) in [("eth1", Some("Wired connection 1")), ("eth2", None)] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let before = fingerprint(&fake);
        let (listener, guard) = guard().await;
        let (mut listener, mut used) = (Some(listener), Vec::new());
        let change = addition_for(interface);
        let result = manager
            .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
                if text.starts_with("changed") {
                    listener.take();
                    fake.state().failing.insert("Delete", 3);
                }
                if text.starts_with("cannot undo it yet") {
                    used.push(fake.active(interface));
                }
            })
            .await
            .unwrap();
        assert_undone(result);
        assert_eq!(used, vec![back.map(str::to_owned); 3]);
        assert_eq!(fingerprint(&fake), before);
    }
}

#[tokio::test]
async fn adapters_that_must_not_be_used_stay_so() {
    for add in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("by itself", "eth2"));
        fake.store(support::automatic("spare", "eth2"));
        {
            let mut state = fake.state();
            state.device("eth2").autoconnect = false;
            state.named("by itself").eligible = true;
        }
        let before = fingerprint(&fake);
        let change = match add {
            true => addition_for("eth2"),
            false => activation(&manager, "spare", "eth2").await,
        };
        bad(&manager, &change).await;
        assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
    }
    // Also if the adapter is up.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth1"));
    fake.state().device("eth1").autoconnect = false;
    let before = fingerprint(&fake);
    let change = activation(&manager, "spare", "eth1").await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
}

#[tokio::test]
async fn adapters_that_others_configured_cannot_go_back_to_that() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
    let wanted = "eth2 was not configured by NetworkManager, which cannot be put back";
    let settings = [("ipv6.method", "link-local")];
    let change = update(&manager, "made by others", &settings).await;
    // Nothing is lost by a change that is refused.
    fake.state().failing.insert("Update2", 1);
    assert_undone(good(&manager, &change).await);
    let temporary = reapplication(&manager, "eth2", "wifi.ssid", "nonsense").await;
    assert_undone(good(&manager, &temporary).await);
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {}).await;
    assert_eq!(outcome, Err(wanted.to_owned()));

    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
    let temporary = reapplication(&manager, "eth2", settings[0].0, settings[0].1).await;
    let (_, outcome) = bad_for(&manager, &temporary, Duration::from_secs(60), || {}).await;
    assert_eq!(outcome, Err(wanted.to_owned()));
}

#[tokio::test]
async fn what_networkmanager_started_by_itself_is_left_alone() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("by itself", "eth2"));
    // It is used as soon as the added profile is deleted.
    let (_, outcome) = bad_for(
        &manager,
        &addition_for("eth2"),
        Duration::from_secs(60),
        || fake.state().named("by itself").eligible = true,
    )
    .await;
    assert_eq!(outcome, Ok(()));
    assert_eq!(fake.active("eth2").as_deref(), Some("by itself"));
    let calls = fake.calls();
    assert!(
        calls.iter().all(|call| !call.starts_with("disconnect")),
        "{calls:?}"
    );
}

#[tokio::test]
async fn a_profile_goes_back_to_the_adapter_that_used_it() {
    for busy in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let mut shared = support::automatic("shared", "eth1");
        shared.set("connection.interface-name", "").unwrap();
        fake.store(shared);
        fake.activate("shared", "eth1");
        if busy {
            fake.store(support::automatic("spare", "eth2"));
            fake.activate("spare", "eth2");
        }
        let before = fingerprint(&fake);
        let change = activation(&manager, "shared", "eth2").await;
        bad(&manager, &change).await;
        assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
    }
}

#[tokio::test]
async fn an_adapter_that_loses_its_profile_anyway_is_not_taken_down() {
    // Both names come first once.
    for (user, idle) in [("eth1", "eth2"), ("eth2", "eth1")] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.state().device("eth1").active = None;
        let mut shared = support::automatic("shared", user);
        shared.set("connection.interface-name", "").unwrap();
        fake.store(shared);
        fake.activate("shared", user);
        let change = activation(&manager, "shared", idle).await;
        bad(&manager, &change).await;
        assert_eq!(fake.active(user).as_deref(), Some("shared"));
        let back = format!("activate shared on {user}");
        assert_eq!(fake.calls(), [format!("activate shared on {idle}"), back]);
    }
}

#[tokio::test]
async fn a_profile_that_moves_to_another_adapter_goes_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    fake.activate("spare", "eth2");
    let before = fingerprint(&fake);
    let moving = [("connection.interface-name", "eth2")];
    let change = update(&manager, "Wired connection 1", &moving).await;
    let active = RefCell::new(None);
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        active.replace(fake.active("eth2"));
    })
    .await;
    assert_eq!(active.into_inner().as_deref(), Some("Wired connection 1"));
    assert_eq!(outcome, Ok(()));
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
}

#[tokio::test]
async fn a_stored_profile_can_be_changed_and_used() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut spare = support::automatic("spare", "eth2");
    spare.set("connection.autoconnect", "no").unwrap();
    fake.store(spare);
    let before = fingerprint(&fake);
    let mut change = update(&manager, "spare", &[("ipv6.method", "disabled")]).await;
    let done = kept(good(&manager, &change).await);
    assert_eq!(done.applied, Applied::NotActive);
    let back = update(&manager, "spare", &[("ipv6.method", "auto")]).await;
    kept(good(&manager, &back).await);
    assert_eq!(fingerprint(&fake), before);

    let profile = manager.profile("spare").await.unwrap();
    let Change::Update {
        profile: old,
        activate_on,
        ..
    } = &mut change
    else {
        panic!("{change:?}");
    };
    **old = profile;
    *activate_on = Some("eth2".to_owned());
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
    let Change::Update { profile, .. } = &mut change else {
        panic!("{change:?}");
    };
    **profile = manager.profile("spare").await.unwrap();
    let done = kept(good(&manager, &change).await);
    assert_eq!(done.applied, Applied::Reactivated);
    assert_eq!(fake.active("eth2").as_deref(), Some("spare"));
}

#[tokio::test]
async fn profiles_that_are_used_by_themselves_are_named() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut spare = support::automatic("spare", "eth2");
    spare.set("connection.autoconnect", "no").unwrap();
    fake.store(spare);
    let change = update(&manager, "spare", &[("ipv6.method", "disabled")]).await;
    let (_listener, guard) = guard().await;
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
            if text.starts_with("changed") {
                fake.activate("spare", "eth2");
            }
        })
        .await
        .unwrap();
    assert_eq!(kept(result).applied, Applied::ByItself);
}

#[tokio::test]
async fn a_profile_can_be_added_for_later() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().device("eth2").carrier = false;
    let mut change = addition_for("eth2");
    let Change::Add { activate_on, .. } = &mut change else {
        panic!("{change:?}");
    };
    *activate_on = None;
    let before = fingerprint(&fake);
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before);
    let done = kept(good(&manager, &change).await);
    assert_eq!(done.applied, Applied::NotActive);
    // NetworkManager uses it when there is a cable.
    assert!(fake.state().named("new").eligible);
}

#[tokio::test]
async fn effects_are_expected_where_a_profile_is_used() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("unused", "eth1"));
    let mut free = support::automatic("free", "eth2");
    free.set("connection.interface-name", "").unwrap();
    fake.store(free);
    fake.activate("free", "eth2");
    let devices = manager.devices().await.unwrap();
    // The adapter, as what the expectation says if it is not there.
    let adapter = |change: &Change| {
        let expectation = Expectation::of(change, &devices)?;
        let missing = expectation.missing(None, &[], None).join(", ");
        Some(missing.replace("there is no adapter ", ""))
    };
    let method = ("ipv6.method", "disabled");
    let moving = ("connection.interface-name", "eth2");
    for (id, assignment, wanted) in [
        ("Wired connection 1", method, Some("eth1")),
        ("Wired connection 1", moving, Some("eth2")),
        ("unused", method, None),
        ("free", method, Some("eth2")),
    ] {
        let mut change = update(&manager, id, &[assignment]).await;
        assert_eq!(adapter(&change).as_deref(), wanted, "{id} {assignment:?}");
        let Change::Update { activate_on, .. } = &mut change else {
            panic!("{change:?}");
        };
        *activate_on = Some("eth9".to_owned());
        assert_eq!(adapter(&change).as_deref(), Some("eth9"));
    }
    let mut change = addition();
    assert_eq!(adapter(&change).as_deref(), Some("eth1"));
    let Change::Add { activate_on, .. } = &mut change else {
        panic!("{change:?}");
    };
    *activate_on = None;
    assert_eq!(adapter(&change), None);
    let change = activation(&manager, "unused", "eth1").await;
    assert_eq!(adapter(&change).as_deref(), Some("eth1"));
    let change = reapplication(&manager, "eth2", method.0, method.1).await;
    assert_eq!(adapter(&change).as_deref(), Some("eth2"));
    // An adapter that should be down can be missing.
    assert_eq!(adapter(&disconnection("eth1")).as_deref(), Some(""));
}

// What NetworkManager makes of settings

#[tokio::test]
async fn attributes_of_routes_are_put_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let routes = |table: &str| format!("198.51.100.0/24 via 192.0.2.1 table {table}");
    let before = update(
        &manager,
        "Wired connection 1",
        &[("ipv4.routes", &routes("100"))],
    )
    .await;
    manager.change(&before).await.unwrap();
    let before = fingerprint(&fake);
    let change = update(
        &manager,
        "Wired connection 1",
        &[("ipv4.routes", &routes("200"))],
    )
    .await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn wifi_profiles_are_stored_as_networkmanager_stores_them() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let change = Change::Add {
        settings: Settings::wifi("backup", "other network", "a password").unwrap(),
        storage: Storage::Disk,
        activate_on: Some("wlan0".to_owned()),
    };
    kept(good(&manager, &change).await);
    assert_eq!(fake.active("wlan0").as_deref(), Some("backup"));
    assert_eq!(fake.password("backup").as_deref(), Some("a password"));
}

#[tokio::test]
async fn netplan_is_known_to_change_protection() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let required = ("wifi-security.pmf", "required");
    let change = update(&manager, "home", &[required]).await;
    let reason = assert_undone(good(&manager, &change).await).to_string();
    assert!(
        reason.contains("wifi-security.pmf is nothing and not required"),
        "{reason}"
    );
    assert!(reason.contains("netplan"), "{reason}");
    assert_eq!(fingerprint(&fake), before);

    let sae = ("wifi-security.key-mgmt", "sae");
    let change = update(&manager, "home", &[sae]).await;
    kept(good(&manager, &change).await);
    let stored = fake.settings("home").unwrap();
    let pmf = stored.get("wifi-security.pmf").unwrap();
    assert_eq!(pmf.as_deref(), Some("required"));

    let psk = ("wifi-security.key-mgmt", "wpa-psk");
    let change = update(&manager, "home", &[psk]).await;
    bad(&manager, &change).await;
    assert_eq!(fake.settings("home").unwrap(), stored);
    let change = update(&manager, "home", &[psk]).await;
    kept(good(&manager, &change).await);
    assert_eq!(fingerprint(&fake), before);
}
