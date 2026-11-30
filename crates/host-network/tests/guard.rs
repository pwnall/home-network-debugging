//! Guarded changes against a fake NetworkManager.

mod support;

use std::cell::{Cell, RefCell};
use std::future::{pending, ready};
use std::time::Duration;

use connection_check::ConnectionCheck;
use host_network::effect::{Expectation, Radio};
use host_network::guard::{Done, UndoReason};
use host_network::kernel::Kernel;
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

/// The same, but the adapter that uses the profile is left alone.
async fn storing(manager: &Manager, id: &str, assignments: &[(&str, &str)]) -> Change {
    let change = update(manager, id, assignments).await;
    let Change::Update {
        profile,
        settings,
        storage,
        ..
    } = change
    else {
        panic!("{change:?}");
    };
    Change::Store {
        profile,
        settings,
        storage,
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

/// What is said about an undone change although it does not show.
#[track_caller]
fn notes(result: &Guarded) -> &[String] {
    let Guarded::Undone { notes, .. } = result else {
        panic!("{result:?}");
    };
    notes
}

/// What has to be said about a profile that was kept from being used by itself.
fn is_blocked(id: &str) -> String {
    format!(
        "NetworkManager does not use the profile {id:?} by itself until it is used on purpose, a cable is plugged in \
         for it, or NetworkManager restarts"
    )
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
async fn cut(
    manager: &Manager,
    change: &Change,
    give_up: Duration,
    mut meanwhile: impl FnMut(),
) -> Guarded {
    let (listener, mut guard) = guard().await;
    guard.give_up = give_up;
    let mut listener = Some(listener);
    manager
        .change_guarded(change, &guard, nothing_missing, pending(), |text| {
            if text.starts_with("changed") {
                listener.take();
                meanwhile();
            }
        })
        .await
        .unwrap()
}

/// The same, with how it was undone.
async fn bad_for(
    manager: &Manager,
    change: &Change,
    give_up: Duration,
    meanwhile: impl FnMut(),
) -> (UndoReason, Result<(), String>) {
    undone(cut(manager, change, give_up, meanwhile).await)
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
        let calls = fake.calls();
        assert_eq!(fingerprint(&fake), before, "{calls:?}");
        assert!(calls.len() >= 4, "{calls:?}");
        // The adapter does not have to be down in between.
        assert!(!calls.contains(&"disconnect eth1".to_owned()), "{calls:?}");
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
async fn a_profile_in_memory_can_be_used_and_stored() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store_generated(support::automatic("spare", "eth2"));
    let before = fingerprint(&fake);
    for keep in [false, true] {
        let mut change = update(&manager, "spare", &[]).await;
        let Change::Update {
            storage,
            activate_on,
            ..
        } = &mut change
        else {
            panic!("{change:?}");
        };
        (*storage, *activate_on) = (Storage::Disk, Some("eth2".to_owned()));
        if !keep {
            bad(&manager, &change).await;
            assert_eq!(fingerprint(&fake), before);
            continue;
        }
        kept(good(&manager, &change).await);
        assert_eq!(fake.active("eth2").as_deref(), Some("spare"));
        let mut state = fake.state();
        let profile = state.named("spare");
        assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
    }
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

/// What has to be said about an added profile that got to disk.
const ON_DISK: &str = "the new profile \"new\" is on disk now with connection.autoconnect=no, and can be deleted \
                       with 'profiles delete'";

/// Checks that an added profile is on disk, and not used, now or later.
#[track_caller]
fn assert_only_on_disk(fake: &Fake, interface: &str, used: Option<&str>) {
    assert_eq!(fake.active(interface).as_deref(), used);
    let calls = fake.calls();
    let mut state = fake.state();
    assert_eq!(state.netplan_rewrites, 0, "{calls:?}");
    assert!(!calls.contains(&"delete new".to_owned()), "{calls:?}");
    let profile = state.named("new");
    assert!(!profile.in_memory);
    assert!(!profile.disk.as_ref().unwrap().autoconnect());
    state.device(interface).active = None;
    state.use_by_itself();
    let uuid = state.named("new").settings.uuid().map(str::to_owned);
    assert_ne!(state.device(interface).active, uuid);
}

#[tokio::test]
async fn what_got_to_disk_is_not_deleted_there() {
    // Netplan drops a setting, which only shows on disk. Or the answer to the last step is lost.
    for lost in [false, true] {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_secs(5)).await;
        let mut settings = Settings::wifi("new", "other network", "a password").unwrap();
        if !lost {
            settings.set("wifi-security.pmf", "required").unwrap();
        }
        let change = Change::Add {
            settings,
            storage: Storage::Disk,
            activate_on: Some("wlan0".to_owned()),
        };
        let (_listener, guard) = guard().await;
        let result = manager
            .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
                if lost && text.starts_with("changed") {
                    fake.state().silent.insert("Update2", 0);
                }
            })
            .await
            .unwrap();
        let (reason, outcome) = undone(result);
        assert_eq!(outcome, Err(ON_DISK.to_owned()), "{reason}");
        assert_eq!(fake.password("new").as_deref(), Some("a password"));
        assert_only_on_disk(&fake, "wlan0", Some("home"));
    }
}

#[tokio::test]
async fn what_is_still_on_its_way_to_disk_does_not_get_there() {
    let fake = Fake::new();
    let manager = fake.impatient_manager(Duration::from_secs(5)).await;
    let before = fingerprint(&fake);
    let (_listener, guard) = guard().await;
    let result = manager
        .change_guarded(&addition(), &guard, nothing_missing, pending(), |text| {
            if text.starts_with("changed") {
                fake.state().silent.insert("Update2", 8);
            }
        })
        .await
        .unwrap();
    let reason = assert_undone(result).to_string();
    assert!(reason.contains("timed out"), "{reason}");
    // The fingerprint has how often netplan rewrote its files.
    assert_eq!(fingerprint(&fake), before);
    // After a change of the profile, NetworkManager would have refused the late request.
    let calls = fake.calls();
    let last = calls.len() - 2;
    assert_eq!(calls[last..], ["update new", "delete new"]);
}

#[tokio::test]
async fn what_somebody_stored_on_disk_is_not_deleted_there() {
    // The adapter used something else, or nothing. Or the profile is not used at all.
    for (interface, used, later) in [
        ("eth1", Some("Wired connection 1"), false),
        ("eth2", None, false),
        ("eth2", None, true),
    ] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let mut change = addition_for(interface);
        if later {
            fake.state().device(interface).carrier = false;
            let Change::Add { activate_on, .. } = &mut change else {
                panic!("{change:?}");
            };
            *activate_on = None;
        }
        let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
            let mut state = fake.state();
            let profile = state.named("new");
            profile.in_memory = false;
            profile.disk = Some(profile.settings.clone());
            profile.version += 1;
        })
        .await;
        assert_eq!(outcome, Err(ON_DISK.to_owned()));
        assert!(fake.state().device(interface).autoconnect);
        fake.state().device(interface).carrier = true;
        assert_only_on_disk(&fake, interface, used);
    }
}

#[tokio::test]
async fn adapters_go_back_from_a_profile_that_stays_on_disk() {
    // Like after a logout: NetworkManager still lets this user change adapters, but not profiles.
    for (interface, used) in [("eth1", Some("Wired connection 1")), ("eth2", None)] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let change = addition_for(interface);
        let (_, outcome) = bad_for(&manager, &change, Duration::ZERO, || {
            let mut state = fake.state();
            state.denied.push("Update2");
            let profile = state.named("new");
            profile.in_memory = false;
            profile.disk = Some(profile.settings.clone());
        })
        .await;
        let wanted = "the new profile \"new\" is on disk now, and can be used by itself: NetworkManager does not let \
                      this user change the profile \"new\"";
        assert_eq!(outcome, Err(wanted.to_owned()));
        assert_eq!(fake.active(interface).as_deref(), used);
        assert_eq!(fake.state().netplan_rewrites, 0);
    }
}

#[tokio::test]
async fn what_got_to_disk_is_not_deleted_there_later() {
    // It takes a while, and somebody changes the profile in memory. That version hides the one on disk.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (listener, guard) = guard().await;
    let (mut listener, mut looks) = (Some(listener), 0);
    let change = addition_for("eth1");
    let result = manager
        .change_guarded(&change, &guard, nothing_missing, pending(), |text| {
            let mut state = fake.state();
            if text.starts_with("changed") {
                listener.take();
                let profile = state.named("new");
                profile.in_memory = false;
                profile.disk = Some(profile.settings.clone());
                state.failing.insert("ActivateConnection", 3);
            }
            looks += usize::from(text.starts_with("cannot undo it yet"));
            if looks == 1 {
                let profile = state.named("new");
                profile.in_memory = true;
                profile.settings.set("connection.autoconnect", "").unwrap();
                profile.version += 1;
            }
        })
        .await
        .unwrap();
    assert_eq!(undone(result).1, Err(ON_DISK.to_owned()));
    assert_eq!(looks, 3);
    let used = fake.active("eth1");
    assert_eq!(used.as_deref(), Some("Wired connection 1"));
    let mut state = fake.state();
    assert_eq!(state.netplan_rewrites, 0);
    assert!(!state.named("new").settings.autoconnect());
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

/// A profile that only is in memory. Its adapter has other settings, and another profile on disk can be hidden.
fn make_different(fake: &Fake) {
    fake.make_generated("Wired connection 1");
    let mut state = fake.state();
    let settings = &mut state.device("eth1").applied;
    settings.set("ipv6.method", "disabled").unwrap();
}

#[tokio::test]
async fn a_profile_can_be_stored_without_its_adapter() {
    for guarded in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        make_different(&fake);
        let device = fake.state().device("eth1").clone();
        let mut change = storing(&manager, "Wired connection 1", &[("ethernet.mtu", "1400")]).await;
        let Change::Store { storage, .. } = &mut change else {
            panic!("{change:?}");
        };
        *storage = Storage::Disk;
        let before = fingerprint(&fake);
        if guarded {
            let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
                // It gets to disk at last.
                assert_eq!(fake.state().named("Wired connection 1").disk, None);
            })
            .await;
            assert_eq!(outcome, Ok(()));
            assert_eq!(fingerprint(&fake), before);
            let Change::Store { profile, .. } = &mut change else {
                panic!("{change:?}");
            };
            **profile = manager.profile("Wired connection 1").await.unwrap();
        }
        let done = match guarded {
            true => kept(good(&manager, &change).await),
            false => manager.change(&change).await.unwrap(),
        };
        assert_eq!(done.applied, Applied::LeftAlone);
        assert_eq!(done.diffs.len(), 1);
        let mut state = fake.state();
        assert_eq!(state.device("eth1").applied, device.applied);
        let profile = state.named("Wired connection 1");
        assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
        let mut calls = state.calls.iter();
        assert!(calls.all(|call| call.starts_with("update")));
    }
    // Profiles that are not in use can be stored too.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth1"));
    let change = storing(&manager, "spare", &[("ethernet.mtu", "1400")]).await;
    let done = kept(good(&manager, &change).await);
    assert_eq!(done.applied, Applied::NotActive);
}

#[tokio::test]
async fn a_password_can_be_stored_without_the_adapter() {
    // It is not tried then.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let change = storing(&manager, "home", &[("wifi-security.psk", "a new password")]).await;
    assert!(change.replaces_secrets_of().is_some());
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before);
    assert_eq!(fake.password("home").as_deref(), Some("the password"));
    let change = storing(&manager, "home", &[("wifi-security.psk", "a new password")]).await;
    kept(good(&manager, &change).await);
    assert_eq!(fake.password("home").as_deref(), Some("a new password"));
    let activate = "activate home on wlan0".to_owned();
    assert!(!fake.calls().contains(&activate), "{:?}", fake.calls());
}

// Without a guard

#[tokio::test]
async fn what_is_not_guarded_is_stored_at_once() {
    for new in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let id = if new { "new" } else { "Wired connection 1" };
        fake.make_generated("Wired connection 1");
        fake.state().unusable.push(id.to_owned());
        let mac = ("ethernet.cloned-mac-address", "02:00:00:00:00:99");
        let change = match new {
            true => addition(),
            false => {
                let mut change = update(&manager, id, &[mac]).await;
                let Change::Update { storage, .. } = &mut change else {
                    panic!("{change:?}");
                };
                *storage = Storage::Disk;
                change
            }
        };
        let failed = manager.change(&change).await.unwrap_err();
        assert!(failed.changed, "{failed}");
        let mut state = fake.state();
        let profile = state.named(id);
        assert!(!profile.in_memory, "{failed}");
        assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
    }
}

#[tokio::test]
async fn failures_say_whether_something_can_be_different() {
    let denied = |method: &'static str| {
        move |state: &mut support::State| {
            state.denied.push(method);
        }
    };
    let silent = |method: &'static str| {
        move |state: &mut support::State| {
            state.silent.insert(method, 0);
        }
    };
    let forgotten = |state: &mut support::State| state.forgotten.push(("ipv4", "never-default"));
    let gone = |state: &mut support::State| {
        state.devices.retain(|device| device.interface != "eth2");
    };
    type Obstacle = Box<dyn Fn(&mut support::State)>;
    let cases: [(&str, Obstacle, bool); 12] = [
        ("update", Box::new(denied("Update2")), false),
        ("update", Box::new(denied("Reapply")), true),
        ("update", Box::new(silent("Update2")), true),
        ("update", Box::new(forgotten), true),
        ("add", Box::new(denied("AddConnection2")), false),
        ("add", Box::new(denied("ActivateConnection")), true),
        ("use", Box::new(denied("ActivateConnection")), false),
        ("use", Box::new(gone), false),
        ("reapply", Box::new(denied("Reapply")), false),
        ("reapply", Box::new(silent("Reapply")), true),
        ("disconnect", Box::new(denied("Disconnect")), false),
        // The adapter is down, but cannot be used by itself.
        ("disconnect", Box::new(denied("Set")), true),
    ];
    for (number, (kind, obstacle, changed)) in cases.into_iter().enumerate() {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_secs(5)).await;
        fake.store(support::automatic("spare", "eth2"));
        let change = match kind {
            "update" => isolation(&manager).await,
            "add" => addition(),
            "use" => activation(&manager, "spare", "eth2").await,
            "reapply" => reapplication(&manager, "eth1", "ipv6.method", "disabled").await,
            _ => Change::Disconnect {
                interface: "eth1".to_owned(),
                autoconnect: true,
            },
        };
        obstacle(&mut fake.state());
        let failed = manager.change(&change).await.unwrap_err();
        assert_eq!(failed.changed, changed, "{number}: {kind}: {failed}");
    }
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
        assert!(count("stop using spare on eth1") > 0, "{calls:?}");
        // Nor after another attempt that failed.
        assert!(count("(use spare on eth1)") <= 1, "{calls:?}");
    }
}

#[tokio::test]
async fn an_undone_profile_does_not_come_back_with_the_link() {
    // The device at the other end restarts, and the adapter had nothing to go back to.
    for (id, gone) in [
        ("spare", false),
        ("spare", true),
        ("changed", false),
        ("blocked", false),
    ] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic(id, "eth2"));
        {
            // Without the change, NetworkManager leaves the profile alone when the link was gone for a while.
            let mut state = fake.state();
            for carrier in [false, true] {
                state.device("eth2").carrier = carrier;
                state.use_by_itself();
            }
            // Nor is it used if NetworkManager must not use the adapter.
            state.device("eth2").autoconnect = id != "blocked";
        }
        assert_eq!(fake.active("eth2"), None);
        let change = match id {
            "changed" => {
                let mut change = update(&manager, id, &[("ethernet.mtu", "1400")]).await;
                let Change::Update { activate_on, .. } = &mut change else {
                    panic!("{change:?}");
                };
                *activate_on = Some("eth2".to_owned());
                change
            }
            _ => activation(&manager, id, "eth2").await,
        };
        let mut away = None;
        let before = fake.settings(id);
        let (_, outcome) = bad_for(&manager, &change, Duration::from_millis(300), || {
            let mut state = fake.state();
            let device = state.device("eth2");
            device.carrier = false;
            (device.active, device.applied) = (None, Settings::new());
            if gone {
                away = Some(device.clone());
                state.devices.retain(|device| device.interface != "eth2");
            }
        })
        .await;
        assert_eq!(outcome, Ok(()));
        assert_eq!(fake.settings(id), before);
        {
            let mut state = fake.state();
            state.devices.extend(away);
            state.device("eth2").carrier = true;
            state.device("eth2").autoconnect = true;
            state.use_by_itself();
        }
        assert_eq!(fake.active("eth2"), None, "{id}: {:?}", fake.calls());
    }
}

#[tokio::test]
async fn an_undone_profile_does_not_come_back_on_another_adapter() {
    // The profile is for any adapter. NetworkManager did not use it by itself before.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut free = support::automatic("free", "eth1");
    free.set("connection.interface-name", "").unwrap();
    fake.store(free);
    fake.state().use_by_itself();
    assert_eq!(fake.active("eth2"), None);
    let before = fingerprint(&fake);
    let change = activation(&manager, "free", "eth1").await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before);
    // NetworkManager looks for profiles for idle adapters whenever one is added or changed.
    fake.state().use_by_itself();
    assert_eq!(fake.active("eth2"), None, "{:?}", fake.calls());
    // It is kept from that before NetworkManager can look.
    assert_eq!(
        fake.calls(),
        [
            "activate free on eth1",
            "autoconnect eth1 false",
            "stop using free on eth1",
            "activate Wired connection 1 on eth1"
        ]
    );
}

#[tokio::test]
async fn an_undone_update_does_not_let_the_profile_come_back() {
    // NetworkManager had given up on the profile. Or the adapter loses its link. Or the profile cannot be used.
    for case in ["not undone", "no link", "link lost", "refused", "stored"] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let mut free = support::automatic("free", "eth1");
        free.set("connection.interface-name", "").unwrap();
        fake.store(free);
        fake.state().device("eth2").carrier = case == "link lost";
        let mut change = update(&manager, "free", &[("ethernet.mtu", "1400")]).await;
        if case == "refused" {
            let Change::Update { activate_on, .. } = &mut change else {
                panic!("{change:?}");
            };
            *activate_on = Some("eth1".to_owned());
            fake.state().failing.insert("ActivateConnection", 1);
        }
        if case == "stored" {
            change = storing(&manager, "free", &[]).await;
        }
        if case != "not undone" {
            let give_up = Duration::from_secs(60);
            let result = cut(&manager, &change, give_up, || {
                let mut state = fake.state();
                let device = state.device("eth2");
                device.carrier = false;
                (device.active, device.applied) = (None, Settings::new());
            })
            .await;
            assert_eq!(notes(&result), [is_blocked("free")], "{case}");
            assert_undone(result);
            let calls = fake.calls();
            let count = calls.iter().filter(|call| *call == "update free").count();
            assert_eq!(count, 2, "{case}: {calls:?}");
        }
        {
            let mut state = fake.state();
            state.device("eth2").carrier = true;
            state.use_by_itself();
        }
        assert_eq!(fake.active("eth2"), None, "{case}: {:?}", fake.calls());
    }
}

/// How a request is carried out that was not answered.
#[derive(Clone, Copy)]
struct Late {
    /// After so many looks at the adapters, while things are put back.
    looks: u32,
    /// The adapter loses its link right then.
    unplugged: bool,
    /// The profile is changed before it is used.
    changed: bool,
}

/// Uses a profile for any adapter. The request to do so is carried out late.
async fn activate_late(interface: &'static str, late: Late) {
    let fake = Fake::new();
    let manager = fake.impatient_manager(Duration::from_millis(500)).await;
    let mut free = support::automatic("free", "eth1");
    free.set("connection.interface-name", "").unwrap();
    let uuid = free.uuid().map(str::to_owned);
    fake.store(free);
    let used = fake.active(interface);
    let change = match late.changed {
        false => activation(&manager, "free", interface).await,
        true => {
            let mut change = update(&manager, "free", &[("ethernet.mtu", "1400")]).await;
            let Change::Update { activate_on, .. } = &mut change else {
                panic!("{change:?}");
            };
            *activate_on = Some(interface.to_owned());
            // Otherwise, it is used there as soon as it is changed.
            fake.state().device("eth2").autoconnect = interface != "eth2";
            change
        }
    };
    {
        let mut state = fake.state();
        state.silent.insert("ActivateConnection", late.looks);
        state.meanwhile = Some(Box::new(move |method, state| {
            let device = state.device(interface);
            if late.unplugged && method == "GetDevices" && device.active == uuid {
                device.carrier = false;
                (device.active, device.applied) = (None, Settings::new());
            }
        }));
    }
    let (_listener, guard) = guard().await;
    let plug_in = |text: &str| {
        if text.contains("it has no link") {
            fake.state().device(interface).carrier = true;
        }
    };
    let result = manager.change_guarded(&change, &guard, nothing_missing, pending(), plug_in);
    assert_undone(result.await.unwrap());
    {
        // NetworkManager looks for profiles for idle adapters whenever there is a link, or a profile was changed.
        let mut state = fake.state();
        state.meanwhile = None;
        state.device(interface).carrier = true;
        state.device("eth2").autoconnect = true;
        state.use_by_itself();
    }
    let calls = fake.calls();
    let activate = format!("activate free on {interface}");
    assert!(calls.contains(&activate), "{calls:?}");
    assert_eq!(fake.active(interface), used, "{}: {calls:?}", late.looks);
    assert_eq!(fake.active("eth2"), None, "{}: {calls:?}", late.looks);
}

#[tokio::test]
async fn a_late_activation_does_not_let_the_profile_come_back() {
    for looks in 0..9 {
        let late = Late {
            looks,
            unplugged: false,
            changed: false,
        };
        activate_late("eth1", late).await;
    }
}

#[tokio::test]
async fn a_late_activation_that_nobody_sees_does_not_either() {
    for looks in 0..9 {
        let late = Late {
            looks,
            unplugged: true,
            changed: false,
        };
        activate_late("eth1", late).await;
    }
}

#[tokio::test]
async fn a_late_activation_on_an_idle_adapter_does_not_either() {
    for looks in 0..9 {
        let late = Late {
            looks,
            unplugged: true,
            changed: false,
        };
        activate_late("eth2", late).await;
    }
}

#[tokio::test]
async fn a_late_activation_of_a_changed_profile_does_not_either() {
    for looks in 0..9 {
        let late = Late {
            looks,
            unplugged: true,
            changed: true,
        };
        activate_late("eth1", late).await;
    }
}

#[tokio::test]
async fn a_late_activation_of_a_changed_profile_on_an_idle_adapter_does_not_either() {
    for looks in 0..9 {
        let late = Late {
            looks,
            unplugged: true,
            changed: true,
        };
        activate_late("eth2", late).await;
    }
}

#[tokio::test]
async fn a_late_activation_does_not_let_the_profile_come_back_if_nothing_else_works() {
    // It is carried out, and the adapter loses its link for good.
    let fake = Fake::new();
    let manager = fake.impatient_manager(Duration::from_millis(500)).await;
    let mut free = support::automatic("free", "eth1");
    free.set("connection.interface-name", "").unwrap();
    fake.store(free);
    fake.state().device("eth2").carrier = false;
    let change = activation(&manager, "free", "eth1").await;
    {
        let mut state = fake.state();
        state.silent.insert("ActivateConnection", 0);
        let uuid = state.named("free").settings.uuid().map(str::to_owned);
        state.meanwhile = Some(Box::new(move |method, state| {
            let device = state.device("eth1");
            if method == "GetAll" && device.active == uuid {
                device.carrier = false;
                (device.active, device.applied) = (None, Settings::new());
            }
        }));
    }
    let (_listener, mut guard) = guard().await;
    guard.give_up = Duration::ZERO;
    let result = manager.change_guarded(&change, &guard, nothing_missing, pending(), |_| {});
    let result = result.await.unwrap();
    assert_eq!(notes(&result), [is_blocked("free")]);
    let problem = undone(result).1.unwrap_err();
    assert!(problem.contains("it has no link"), "{problem}");
    let mut state = fake.state();
    state.device("eth2").carrier = true;
    state.use_by_itself();
    assert_eq!(state.device("eth2").active, None);
}

#[tokio::test]
async fn what_was_seen_in_use_is_not_stored_once_more() {
    // The request to use the profile is carried out, but its answer comes too late.
    for looks in [0, 6] {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_millis(500)).await;
        fake.store(support::automatic("spare", "eth1"));
        let before = fingerprint(&fake);
        fake.state().silent.insert("ActivateConnection", looks);
        let change = activation(&manager, "spare", "eth1").await;
        assert_undone(good(&manager, &change).await);
        assert_eq!(fingerprint(&fake), before);
        let update = "update spare".to_owned();
        assert!(!fake.calls().contains(&update), "{:?}", fake.calls());
    }
}

#[tokio::test]
async fn an_adapter_that_goes_down_late_comes_back() {
    // The request to take the adapter down is not answered, and carried out when it is in use again. The adapter was
    // not up before, or it was.
    for (looks, up) in [(0, true), (5, true), (12, true), (2, false), (5, false)] {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_millis(500)).await;
        fake.store(support::automatic("spare", "eth1"));
        if !up {
            fake.state().device("eth1").polls_left = u32::MAX;
        }
        let before = fingerprint(&fake);
        let change = activation(&manager, "spare", "eth1").await;
        let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
            fake.state().silent.insert("DeactivateConnection", looks);
        })
        .await;
        assert_eq!(outcome, Ok(()));
        let calls = fake.calls();
        assert_eq!(fingerprint(&fake), before, "{looks}, {up}: {calls:?}");
        assert!(!fake.state().named("spare").is_considered(), "{calls:?}");
    }
}

#[tokio::test]
async fn an_undone_profile_that_was_taken_down_does_not_come_back() {
    // Going down can take a while.
    for (interface, lingering) in [("eth2", 0), ("eth2", 2), ("eth1", 0), ("eth1", 9)] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.state().lingering = lingering;
        fake.store(support::automatic("spare", interface));
        let used = fake.active(interface);
        let change = activation(&manager, "spare", interface).await;
        bad(&manager, &change).await;
        assert_eq!(fake.active(interface), used);
        for carrier in [false, true] {
            let mut state = fake.state();
            state.device("eth2").carrier = carrier;
            state.use_by_itself();
            assert_eq!(state.device("eth2").active, None);
        }
        // Nothing else is needed for that.
        let calls = fake.calls();
        let update = "update spare".to_owned();
        assert!(!calls.contains(&update), "{calls:?}");
        let stop = format!("stop using spare on {interface}");
        let count = calls.iter().filter(|call| **call == stop).count();
        assert_eq!(count, 1, "{calls:?}");
    }
}

#[tokio::test]
async fn only_profiles_that_can_come_back_are_kept_from_it() {
    // One that is not used by itself, and one that another adapter used.
    for shared in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let mut free = support::automatic("free", "eth1");
        free.set("connection.interface-name", "").unwrap();
        if !shared {
            free.set("connection.autoconnect", "no").unwrap();
        }
        fake.store(free);
        if shared {
            fake.activate("free", "eth2");
        }
        let before = fingerprint(&fake);
        let change = activation(&manager, "free", "eth1").await;
        bad(&manager, &change).await;
        assert_eq!(fingerprint(&fake), before);
        let update = "update free".to_owned();
        assert!(!fake.calls().contains(&update), "{:?}", fake.calls());
    }
}

/// Takes the link away from an adapter.
fn unplug(fake: &Fake, interface: &str) {
    let mut state = fake.state();
    let device = state.device(interface);
    device.carrier = false;
    (device.active, device.applied) = (None, Settings::new());
}

#[tokio::test]
async fn an_undone_profile_that_can_come_back_is_reported() {
    // NetworkManager lets this user change adapters, but not profiles. It also can fail for a while. Nothing can be
    // taken down, as the adapter lost its link.
    for denied in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("spare", "eth2"));
        let before = fake.settings("spare");
        let change = activation(&manager, "spare", "eth2").await;
        let result = cut(&manager, &change, Duration::from_secs(60), || {
            unplug(&fake, "eth2");
            let mut state = fake.state();
            match denied {
                true => state.denied.push("Update2"),
                false => drop(state.failing.insert("Update2", 3)),
            }
        })
        .await;
        assert_eq!(fake.settings("spare"), before);
        let blocked = [is_blocked("spare")];
        let wanted = if denied { &[][..] } else { &blocked };
        assert_eq!(notes(&result), wanted);
        let wanted = "the profile \"spare\" can be used by itself later: NetworkManager does not let this user \
                      change the profile \"spare\"";
        let problem = undone(result).1.err();
        assert_eq!(problem.as_deref(), denied.then_some(wanted));
        let mut state = fake.state();
        assert_eq!(state.named("spare").is_considered(), denied);
    }
}

#[tokio::test]
async fn what_somebody_else_changes_while_a_profile_is_kept_away_stays() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    let change = activation(&manager, "spare", "eth2").await;
    let mut changed = false;
    fake.state().meanwhile = Some(Box::new(move |method, state| {
        if method == "Update2" && !changed {
            changed = true;
            let profile = state.named("spare");
            profile.settings.set("ethernet.mtu", "1400").unwrap();
            profile.version += 1;
        }
    }));
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        unplug(&fake, "eth2");
    })
    .await;
    assert_eq!(outcome, Ok(()));
    let mtu = fake.settings("spare").unwrap().get("ethernet.mtu").unwrap();
    assert_eq!(mtu.as_deref(), Some("1400"));
    assert!(!fake.state().named("spare").is_considered());
}

#[tokio::test]
async fn an_adapter_goes_back_even_if_it_cannot_be_taken_down_first() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth1"));
    let before = fingerprint(&fake);
    let change = activation(&manager, "spare", "eth1").await;
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        fake.state().denied.push("DeactivateConnection");
    })
    .await;
    assert_eq!(outcome, Ok(()));
    assert_eq!(fingerprint(&fake), before);
    let mut state = fake.state();
    assert!(!state.named("spare").is_considered(), "{:?}", state.calls);
    state.use_by_itself();
    assert_eq!(state.device("eth2").active, None);
}

/// Stores a WiFi profile that somebody wrote by hand, with a setting that netplan drops when it writes the profile.
fn store_by_hand(fake: &Fake, id: &str) {
    fake.store(Settings::wifi(id, "other network", "a password").unwrap());
    let mut state = fake.state();
    let profile = state.named(id);
    let settings = &mut profile.settings;
    settings.set("wifi-security.pmf", "required").unwrap();
    profile.disk = Some(profile.settings.clone());
}

#[tokio::test]
async fn an_undone_use_does_not_change_the_profile_on_disk() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    store_by_hand(&fake, "other");
    let before = fingerprint(&fake);
    let change = activation(&manager, "other", "wlan0").await;
    bad(&manager, &change).await;
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
}

#[tokio::test]
async fn what_an_undone_use_changes_on_disk_is_reported() {
    // No adapter uses the profile any more, so it has to be stored to keep it from being used by itself. That may
    // not be answered at first, and be carried out nevertheless.
    for silent in [false, true] {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_millis(500)).await;
        store_by_hand(&fake, "other");
        let home = fake
            .state()
            .named("home")
            .settings
            .uuid()
            .map(str::to_owned);
        {
            let mut state = fake.state();
            state.add_device("wlan1", 2);
            assert_eq!(state.device("wlan0").active, home);
        }
        let change = activation(&manager, "other", "wlan1").await;
        let result = cut(&manager, &change, Duration::from_secs(60), || {
            unplug(&fake, "wlan1");
            if silent {
                fake.state().silent.insert("Update2", 0);
            }
        })
        .await;
        assert_eq!(notes(&result), [is_blocked("other")]);
        let problem = undone(result).1.unwrap_err();
        let wanted = "wifi-security.pmf is nothing and not required";
        assert!(problem.contains(wanted), "{problem}");
        let count = fake.calls();
        let count = count.iter().filter(|call| *call == "update other").count();
        assert_eq!(count, 1 + usize::from(silent));
    }
}

#[tokio::test]
async fn what_an_unanswered_update_changes_on_disk_is_reported() {
    // The request is carried out later. Once, it has the same settings.
    for mtu in ["1400", ""] {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_millis(500)).await;
        store_by_hand(&fake, "other");
        {
            let mut state = fake.state();
            let profile = state.named("other");
            let off = ("connection.autoconnect", "no");
            profile.settings.set(off.0, off.1).unwrap();
            profile.disk = Some(profile.settings.clone());
        }
        let change = update(&manager, "other", &[("wifi.mtu", mtu)]).await;
        fake.state().silent.insert("Update2", 5);
        let problem = undone(good(&manager, &change).await).1.unwrap_err();
        let wanted = "wifi-security.pmf is nothing and not required";
        assert!(problem.contains(wanted), "{problem}");
        let mtu = fake.settings("other").unwrap().get("wifi.mtu").unwrap();
        assert_eq!(mtu, None, "{problem}");
    }
}

#[tokio::test]
async fn an_undone_use_does_not_take_the_fallback_away_silently() {
    // NetworkManager uses it by itself when the other network is gone.
    for undone in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(Settings::wifi("backup", "other network", "a password").unwrap());
        fake.state().named("backup").eligible = true;
        let mut said = false;
        if undone {
            let change = activation(&manager, "backup", "wlan0").await;
            let result = cut(&manager, &change, Duration::from_secs(60), || {}).await;
            said = notes(&result) == [is_blocked("backup")];
            assert_undone(result);
        }
        assert_eq!(fake.active("wlan0").as_deref(), Some("home"));
        {
            let mut state = fake.state();
            state.named("home").eligible = false;
            let device = state.device("wlan0");
            (device.active, device.applied) = (None, Settings::new());
            state.use_by_itself();
        }
        let used = fake.active("wlan0").as_deref() == Some("backup");
        assert_eq!((used, said), (!undone, undone), "{:?}", fake.calls());
    }
}

#[tokio::test]
async fn only_what_could_be_used_by_itself_is_missed() {
    // Not a profile that is not used by itself anyway, one that somebody uses again, one that is gone, or one that
    // was not in use any more when its adapter was to be taken down.
    for case in ["autoconnect=no", "in use", "deleted", "unplugged"] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let mut spare = support::automatic("spare", "eth2");
        let uuid = spare.uuid().map(str::to_owned);
        if case == "autoconnect=no" {
            spare.set("connection.autoconnect", "no").unwrap();
        }
        fake.store(spare);
        let change = match case {
            "autoconnect=no" => activation(&manager, "spare", "eth2").await,
            "in use" | "unplugged" => {
                let mut state = fake.state();
                state.device("eth2").autoconnect = false;
                state.named("spare").eligible = true;
                opening("eth2")
            }
            _ => addition_for("eth2"),
        };
        let stop = format!(
            "stop using {} on eth2",
            if case == "deleted" { "new" } else { "spare" }
        );
        let again = stop.clone();
        fake.state().meanwhile = Some(Box::new(move |method, state| {
            if case == "unplugged" && method == "DeactivateConnection" {
                let device = state.device("eth2");
                device.carrier = false;
                (device.active, device.applied) = (None, Settings::new());
            }
            let eth3 = state.devices.iter().any(|d| d.interface == "eth3");
            if case == "in use" && !eth3 && state.calls.contains(&again) {
                state.add_device("eth3", 1);
                state.device("eth3").active.clone_from(&uuid);
                state.device("eth3").activation = 2000;
            }
        }));
        let result = cut(&manager, &change, Duration::from_secs(60), || {
            if case == "deleted" {
                fake.state().failing.insert("Delete", 1);
            }
        })
        .await;
        assert_eq!(notes(&result), [""; 0], "{case}");
        assert_undone(result);
        let down = fake.calls().contains(&stop);
        assert_eq!(down, case != "unplugged", "{case}");
        if case == "in use" {
            assert_eq!(fake.active("eth3").as_deref(), Some("spare"));
        }
    }
}

#[tokio::test]
async fn an_added_profile_that_stays_in_memory_does_not_come_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let change = addition_for("eth2");
    let (_, outcome) = bad_for(&manager, &change, Duration::ZERO, || {
        let mut state = fake.state();
        state.denied.push("Delete");
        let device = state.device("eth2");
        device.carrier = false;
        (device.active, device.applied) = (None, Settings::new());
    })
    .await;
    let problem = outcome.unwrap_err();
    assert!(problem.contains("delete the profile"), "{problem}");
    let mut state = fake.state();
    state.device("eth2").carrier = true;
    state.use_by_itself();
    assert_eq!(state.device("eth2").active, None);
}

#[tokio::test]
async fn an_undone_profile_is_left_at_last() {
    // Whatever NetworkManager does, it must not stay.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth1"));
    let change = activation(&manager, "spare", "eth1").await;
    let result = cut(&manager, &change, Duration::ZERO, || {
        let mut state = fake.state();
        state.failing.insert("ActivateConnection", 1);
        state.failing.insert("DeactivateConnection", 1);
        // Going down can take a while.
        state.lingering = 9;
    })
    .await;
    assert_eq!(notes(&result), [is_blocked("spare")]);
    assert!(undone(result).1.is_err());
    assert!(fake.state().device("eth1").going_down > 0);
    while fake.state().device("eth1").going_down > 0 {
        manager.devices().await.unwrap();
    }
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
async fn an_adapter_that_came_later_stays_available() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut free = support::automatic("free", "eth1");
    free.set("connection.interface-name", "").unwrap();
    fake.store(free);
    fake.state().device("eth2").carrier = false;
    let change = update(&manager, "free", &[("ethernet.mtu", "1400")]).await;
    let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
        let mut state = fake.state();
        state.add_device("eth3", 1);
        state.use_by_itself();
        assert!(state.device("eth3").active.is_some());
    })
    .await;
    assert_eq!(outcome, Ok(()));
    assert_eq!(fake.active("eth3"), None);
    assert!(fake.state().device("eth3").autoconnect);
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
            "autoconnect eth2 false",
            "stop using spare on eth2",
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
async fn what_others_configured_meanwhile_is_left_alone() {
    // NetworkManager may use the adapter by itself because of the change, but something else configures it.
    for give_up in [Duration::from_secs(60), Duration::ZERO] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.state().device("eth2").autoconnect = false;
        let change = opening("eth2");
        let (_, outcome) = bad_for(&manager, &change, give_up, || {
            fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
            if give_up.is_zero() {
                fake.state().denied.push("Set");
            }
        })
        .await;
        assert_eq!(outcome.is_ok(), !give_up.is_zero(), "{outcome:?}");
        let used = fake.active("eth2");
        let calls = fake.calls();
        assert_eq!(used.as_deref(), Some("made by others"), "{calls:?}");
    }
}

/// Lets NetworkManager use an adapter by itself.
fn opening(interface: &str) -> Change {
    Change::Disconnect {
        interface: interface.to_owned(),
        autoconnect: true,
    }
}

#[tokio::test]
async fn what_networkmanager_started_because_of_the_change_is_undone() {
    // The adapter was down, and NetworkManager must not use it by itself. Or it was in use.
    for in_use in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("by itself", "eth2"));
        if in_use {
            fake.store(support::automatic("spare", "eth2"));
            fake.activate("spare", "eth2");
        }
        {
            let mut state = fake.state();
            state.device("eth2").autoconnect = in_use;
            state.named("by itself").eligible = true;
        }
        let before = fingerprint(&fake);
        let active = RefCell::new(None);
        let change = opening("eth2");
        let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
            active.replace(fake.active("eth2"));
        })
        .await;
        assert_eq!(active.into_inner().as_deref(), Some("by itself"));
        assert_eq!(outcome, Ok(()));
        assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
    }
}

#[tokio::test]
async fn what_others_may_not_read_is_undone_too() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("by itself", "eth2"));
    {
        let mut state = fake.state();
        state.device("eth2").autoconnect = false;
        let profile = state.named("by itself");
        (profile.eligible, profile.unreadable) = (true, true);
    }
    let before = fingerprint(&fake);
    let result = cut(&manager, &opening("eth2"), Duration::from_secs(60), || {
        assert_eq!(fake.active("eth2").as_deref(), Some("by itself"));
    })
    .await;
    assert_eq!(notes(&result), [is_blocked("by itself")]);
    assert_undone(result);
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
}

#[tokio::test]
async fn what_was_started_by_itself_is_not_taken_away_elsewhere_silently() {
    for undone in [false, true] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        let mut free = support::automatic("by itself", "eth2");
        free.set("connection.interface-name", "").unwrap();
        fake.store(free);
        {
            let mut state = fake.state();
            state.device("eth2").autoconnect = false;
            state.named("by itself").eligible = true;
        }
        let mut said = false;
        if undone {
            let change = opening("eth2");
            let result = cut(&manager, &change, Duration::from_secs(60), || {}).await;
            said = notes(&result) == [is_blocked("by itself")];
            assert_undone(result);
        }
        // Another adapter is plugged in.
        let mut state = fake.state();
        state.add_device("eth3", 1);
        state.use_by_itself();
        let used = state.device("eth3").active.is_some();
        assert_eq!((used, said), (!undone, undone), "{:?}", state.calls);
    }
}

#[tokio::test]
async fn what_networkmanager_started_instead_of_the_change_is_undone() {
    // NetworkManager must not use the adapter by itself, but does so if the change does not come up.
    for add in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("by itself", "eth2"));
        fake.store(support::automatic("spare", "eth2"));
        {
            let mut state = fake.state();
            state.device("eth2").autoconnect = false;
            state.named("by itself").eligible = true;
            state.unusable.extend(["new", "spare"].map(str::to_owned));
        }
        let before = fingerprint(&fake);
        let change = match add {
            true => addition_for("eth2"),
            false => activation(&manager, "spare", "eth2").await,
        };
        assert_undone(good(&manager, &change).await);
        let calls = fake.calls();
        let used = "(use by itself on eth2)".to_owned();
        assert!(calls.contains(&used), "{calls:?}");
        assert_eq!(fingerprint(&fake), before, "{calls:?}");
    }
}

#[tokio::test]
async fn what_networkmanager_started_because_of_the_change_is_left_at_last() {
    // It cannot be taken down. Or the profile that the adapter used does not come up.
    for (in_use, give_up) in [(false, 300), (true, 300), (true, 0)] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.store(support::automatic("by itself", "eth2"));
        if in_use {
            fake.store(support::automatic("spare", "eth2"));
            fake.activate("spare", "eth2");
        }
        {
            let mut state = fake.state();
            state.device("eth2").autoconnect = in_use;
            state.named("by itself").eligible = true;
        }
        let change = opening("eth2");
        let give_up = Duration::from_millis(give_up);
        let result = cut(&manager, &change, give_up, || {
            let mut state = fake.state();
            match in_use {
                true => state.unusable.push("spare".to_owned()),
                false => state.denied.push("DeactivateConnection"),
            }
        })
        .await;
        let blocked = [is_blocked("by itself")];
        assert_eq!(notes(&result), if in_use { &blocked[..] } else { &[] });
        let problem = undone(result).1.unwrap_err();
        let (wanted, used) = match in_use {
            true => ("\"spare\" did not come up", None),
            false => (
                "stop using the profile \"by itself\" on eth2",
                Some("by itself"),
            ),
        };
        assert!(problem.contains(wanted), "{problem}");
        assert_eq!(fake.active("eth2").as_deref(), used, "{:?}", fake.calls());
        assert_eq!(fake.state().device("eth2").autoconnect, in_use);
    }
}

#[tokio::test]
async fn idle_adapters_can_be_kept_from_being_used() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    bad(&manager, &disconnection("eth2")).await;
    assert_eq!(fingerprint(&fake), before);
    kept(good(&manager, &disconnection("eth2")).await);
    let calls = fake.calls();
    let [off, on] = ["autoconnect eth2 false", "autoconnect eth2 true"];
    assert_eq!(calls, [off, on, off]);
    // Once is enough, and an adapter that goes down needs nothing else.
    for interface in ["eth2", "eth1"] {
        kept(good(&manager, &disconnection(interface)).await);
        assert!(!fake.state().device(interface).autoconnect);
    }
    assert_eq!(fake.calls()[calls.len()..], ["disconnect eth1"]);
}

#[tokio::test]
async fn what_could_be_used_by_itself_anyway_is_left_alone() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("by itself", "eth2"));
    let (_, outcome) = bad_for(&manager, &opening("eth2"), Duration::from_secs(60), || {
        let mut state = fake.state();
        state.named("by itself").eligible = true;
        state.use_by_itself();
    })
    .await;
    assert_eq!(outcome, Ok(()));
    assert_eq!(fake.active("eth2").as_deref(), Some("by itself"));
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
    assert!(fake.state().named("new").is_considered());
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
        let missing = expectation.missing(None, &[], &Radio::default()).join(", ");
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

#[tokio::test]
async fn power_saving_only_matters_where_it_was_changed_or_wifi_comes_up() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let adapter = Kernel::open().unwrap().adapter("lo").await.unwrap();
    let powersave = |value| ("wifi.powersave", value);
    for (first, assignment, used, wanted) in [
        (
            "default",
            powersave("disable"),
            false,
            "wlan0 still saves power",
        ),
        ("default", powersave("enable"), false, ""),
        ("disable", powersave("default"), false, ""),
        // Somebody else can have turned it on.
        ("disable", ("wifi.mtu", "1400"), false, ""),
        (
            "disable",
            ("wifi.mtu", "1400"),
            true,
            "wlan0 still saves power",
        ),
        ("default", ("wifi.mtu", "1400"), true, ""),
        ("ignore", ("wifi.mtu", "1400"), true, ""),
    ] {
        let devices = manager.devices().await.unwrap();
        let mut home = fake.settings("home").unwrap();
        home.set("wifi.powersave", first).unwrap();
        fake.state().named("home").settings = home;
        let mut change = update(&manager, "home", &[assignment]).await;
        let Change::Update { activate_on, .. } = &mut change else {
            panic!("{change:?}");
        };
        *activate_on = used.then(|| "wlan0".to_owned());
        let radio = Radio {
            ssid: Some("a network".to_owned()),
            power_save: Some(true),
        };
        let expectation = Expectation::of(&change, &devices).unwrap();
        let missing = expectation.missing(Some(&adapter), &[], &radio);
        let about_it = missing.iter().filter(|text| text.contains("power"));
        let about_it: Vec<_> = about_it.map(String::as_str).collect();
        assert_eq!(about_it.join(", "), wanted, "{first} {assignment:?} {used}");
        let change = activation(&manager, "home", "wlan0").await;
        let expectation = Expectation::of(&change, &devices).unwrap();
        let missing = expectation.missing(Some(&adapter), &[], &radio);
        let still = missing
            .iter()
            .any(|text| text.contains("still saves power"));
        assert_eq!(still, first == "disable");
    }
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

#[tokio::test]
async fn an_adapter_that_went_back_is_not_taken_down() {
    // Between looking and taking it down. What is kept away then is the undone profile, and not the old one.
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut free = support::automatic("free", "eth1");
    free.set("connection.interface-name", "").unwrap();
    fake.store(free);
    fake.state().device("eth2").autoconnect = false;
    let before = fingerprint(&fake);
    let change = activation(&manager, "free", "eth1").await;
    let mut back = false;
    let result = cut(&manager, &change, Duration::from_secs(60), || {
        fake.state().meanwhile = Some(Box::new(move |method, state| {
            if !back && method == "DeactivateConnection" {
                back = true;
                let old = state.named("Wired connection 1").settings.clone();
                let device = state.device("eth1");
                device.active = old.uuid().map(str::to_owned);
                device.applied = old;
                (device.activation, device.polls_left) = (3000, 0);
            }
        }));
    })
    .await;
    assert_eq!(notes(&result), [is_blocked("free")]);
    assert_undone(result);
    assert_eq!(fingerprint(&fake), before);
    let mut state = fake.state();
    let calls = &state.calls;
    let used_again = calls.iter().any(|call| call.contains("Wired connection 1"));
    assert!(!used_again, "{calls:?}");
    assert_eq!(state.device("eth1").activation, 3000);
    state.meanwhile = None;
    state.device("eth2").autoconnect = true;
    state.use_by_itself();
    assert_eq!(state.device("eth2").active, None);
}

#[tokio::test]
async fn an_adapter_that_lost_its_profile_goes_back() {
    // Between looking and taking it down, and then it uses nothing.
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth1"));
    let before = fingerprint(&fake);
    let change = activation(&manager, "spare", "eth1").await;
    let mut lost = false;
    let result = cut(&manager, &change, Duration::from_secs(60), || {
        fake.state().meanwhile = Some(Box::new(move |method, state| {
            if !lost && method == "DeactivateConnection" {
                lost = true;
                let device = state.device("eth1");
                (device.active, device.applied) = (None, Settings::new());
            }
        }));
    })
    .await;
    assert_undone(result);
    assert_eq!(fingerprint(&fake), before, "{:?}", fake.calls());
    assert!(!fake.state().named("spare").is_considered());
}

#[tokio::test]
async fn what_is_said_does_not_contradict_itself() {
    let fake = Fake::new();
    let manager = fake.impatient_manager(Duration::from_millis(500)).await;
    fake.store(support::automatic("spare", "eth1"));
    let change = activation(&manager, "spare", "eth1").await;
    let result = cut(&manager, &change, Duration::from_secs(60), || {
        let mut state = fake.state();
        state.silent.insert("DeactivateConnection", u32::MAX);
        state.denied.push("Update2");
    })
    .await;
    let said = notes(&result).to_vec();
    let problem = undone(result).1.unwrap_err();
    let wanted = "\"spare\" can be used by itself later";
    assert!(problem.contains(wanted), "{problem}");
    assert!(fake.state().named("spare").is_considered());
    assert_eq!(said, [""; 0], "{problem}");
}

#[tokio::test]
async fn a_late_use_of_what_was_used_by_itself_does_not_come_back() {
    for looks in 0..9 {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_millis(300)).await;
        fake.store(support::automatic("spare", "eth2"));
        let uuid = fake
            .state()
            .named("spare")
            .settings
            .uuid()
            .map(str::to_owned);
        let mut change = update(&manager, "spare", &[("ethernet.mtu", "1400")]).await;
        let Change::Update { activate_on, .. } = &mut change else {
            panic!("{change:?}");
        };
        *activate_on = Some("eth2".to_owned());
        {
            let mut state = fake.state();
            state.silent.insert("ActivateConnection", looks);
            let mut lost = false;
            state.meanwhile = Some(Box::new(move |method, state| {
                let used = "activate spare on eth2".to_owned();
                let late = state.calls.contains(&used);
                let device = state.device("eth2");
                if late && !lost && method == "GetDevices" && device.active == uuid {
                    lost = true;
                    device.carrier = false;
                    (device.active, device.applied) = (None, Settings::new());
                }
            }));
        }
        let (_listener, guard) = guard().await;
        let result = manager.change_guarded(&change, &guard, nothing_missing, pending(), |_| {});
        assert_undone(result.await.unwrap());
        let mut state = fake.state();
        state.meanwhile = None;
        state.device("eth2").carrier = true;
        state.use_by_itself();
        let calls = state.calls.clone();
        assert_eq!(state.device("eth2").active, None, "{looks}: {calls:?}");
    }
}

#[tokio::test]
async fn what_going_back_to_disk_loses_is_reported() {
    for store in [true, false] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        store_by_hand(&fake, "other");
        let before = fingerprint(&fake);
        let assignments = [("wifi.mtu", "1400")];
        let mut change = match store {
            true => storing(&manager, "other", &assignments).await,
            false => update(&manager, "other", &assignments).await,
        };
        let (Change::Update { storage, .. } | Change::Store { storage, .. }) = &mut change else {
            panic!("{change:?}");
        };
        *storage = Storage::Memory;
        let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {}).await;
        let same = fingerprint(&fake) == before;
        assert!(!same, "netplan keeps it");
        let problem = outcome.unwrap_err();
        assert!(problem.contains("pmf"), "{problem}");
    }
}

#[tokio::test]
async fn an_adapter_that_went_back_is_not_taken_down_very_late() {
    // Nobody looks any more when the requests are carried out.
    for method in ["DeactivateConnection", "Set"] {
        let fake = Fake::new();
        let manager = fake.impatient_manager(Duration::from_millis(300)).await;
        fake.store(support::automatic("spare", "eth1"));
        let before = fingerprint(&fake);
        let change = activation(&manager, "spare", "eth1").await;
        let (_, outcome) = bad_for(&manager, &change, Duration::from_secs(60), || {
            fake.state().silent.insert(method, 60);
        })
        .await;
        assert_eq!(outcome, Ok(()));
        assert_eq!(fingerprint(&fake), before);
        for _ in 0..70 {
            manager.devices().await.unwrap();
        }
        let used = fake.active("eth1");
        assert_eq!(used.as_deref(), Some("Wired connection 1"), "{method}");
        let same = fingerprint(&fake) == before;
        assert!(same || method == "Set", "{method}: {:?}", fake.calls());
    }
}
