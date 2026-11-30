//! Going back to earlier profiles, against a fake NetworkManager.

mod support;

use host_network::manager::Storage;
use host_network::value::Value;
use host_network::{Change, Manager, Settings, Snapshot};
use support::{Fake, cidr};

/// What a change is about.
fn describe(change: &Change) -> String {
    match change {
        Change::Update {
            profile,
            activate_on,
            storage,
            ..
        } => format!("update {} {activate_on:?} {storage:?}", profile.id),
        Change::Add {
            settings,
            activate_on,
            ..
        } => format!("add {} {activate_on:?}", settings.id().unwrap()),
        Change::Activate { profile, interface } => format!("use {} {interface}", profile.id),
        Change::Disconnect {
            interface,
            autoconnect,
        } => format!("disconnect {interface} {autoconnect}"),
        other => format!("{other:?}"),
    }
}

async fn plan(manager: &Manager, snapshot: &Snapshot) -> (Vec<String>, Vec<String>) {
    let (changes, problems) = snapshot.plan(manager).await.unwrap();
    (changes.iter().map(describe).collect(), problems)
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

/// Changes a profile, and the adapter that uses it.
async fn set(manager: &Manager, id: &str, name: &str, value: &str) {
    let profile = manager.profile(id).await.unwrap();
    let mut settings = profile.settings.clone();
    settings.set(name, value).unwrap();
    let change = Change::Update {
        profile: Box::new(profile),
        settings,
        storage: Storage::Keep,
        activate_on: None,
    };
    manager.change(&change).await.unwrap();
}

async fn add(manager: &Manager, settings: Settings, interface: &str) {
    let change = Change::Add {
        settings,
        storage: Storage::Disk,
        activate_on: Some(interface.to_owned()),
    };
    manager.change(&change).await.unwrap();
}

async fn delete(manager: &Manager, id: &str) {
    let profile = manager.profile(id).await.unwrap();
    manager.delete(&profile).await.unwrap();
}

/// What profiles there are, and what adapters use.
fn fingerprint(fake: &Fake) -> String {
    let state = fake.state();
    let profiles: Vec<_> = state
        .profiles
        .iter()
        .map(|profile| (&profile.settings, profile.in_memory, &profile.disk))
        .collect();
    let devices: Vec<_> = state
        .devices
        .iter()
        .map(|device| (&device.interface, &device.active, &device.applied))
        .collect();
    format!("{profiles:?} {devices:?}")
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

    let isolated = [("ipv4.method", "link-local"), ("ipv6.method", "disabled")];
    for (name, value) in isolated {
        set(&manager, "Wired connection 1", name, value).await;
    }
    add(&manager, support::automatic("another", "eth2"), "eth2").await;
    manager.disconnect("wlan0").await.unwrap();
    let now = Snapshot::take(&manager).await.unwrap();
    assert_eq!(snapshot.diff(&now).len(), 4, "{:?}", snapshot.diff(&now));

    assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
    let now = Snapshot::take(&manager).await.unwrap();
    // The new profile is still there, but not in use.
    assert_eq!(snapshot.diff(&now).len(), 1, "{:?}", snapshot.diff(&now));
    delete(&manager, "another").await;
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn deleted_profiles_are_restored_unless_they_had_a_password() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let snapshot = Snapshot::take(&manager).await.unwrap();
    for name in ["home", "Wired connection 1"] {
        delete(&manager, name).await;
    }
    let problems = restore(&manager, &snapshot).await;
    assert_eq!(problems, ["\"home\" was deleted, and its password with it"]);
    assert_eq!(fake.active("eth1").as_deref(), Some("Wired connection 1"));
}

#[tokio::test]
async fn what_others_made_is_left_alone() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let kinds = [("lo", 32, "loopback"), ("bridge0", 13, "bridge")];
    for (name, number, kind) in kinds {
        fake.add_external(name, number, support::external(name, name, kind));
    }
    let snapshot = Snapshot::take(&manager).await.unwrap();
    assert_eq!(snapshot.profiles.len(), 2);
    assert_eq!(snapshot.active.len(), 2);

    // NetworkManager makes these anew when it starts.
    for (name, number, kind) in kinds {
        fake.state()
            .profiles
            .retain(|profile| profile.settings.id() != Some(name));
        fake.add_external(name, number, support::external(name, name, kind));
    }
    let now = Snapshot::take(&manager).await.unwrap();
    assert_eq!(snapshot.diff(&now), []);
    assert_eq!(plan(&manager, &snapshot).await, (vec![], vec![]));

    // Files that exist already have them.
    let mut old = snapshot.clone();
    for (name, _, kind) in kinds {
        let settings = support::external(name, name, kind);
        let uuid = settings.uuid().unwrap().to_owned();
        old.active.insert(name.to_owned(), uuid.clone());
        old.profiles.push(host_network::snapshot::SavedProfile {
            uuid,
            id: name.to_owned(),
            in_memory: true,
            settings,
        });
    }
    assert_eq!(old.diff(&now), []);
    assert_eq!(plan(&manager, &old).await, (vec![], vec![]));
    // An adapter that something else configured was not down, and is not taken down.
    fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
    assert_eq!(plan(&manager, &snapshot).await, (vec![], vec![]));
}

#[tokio::test]
async fn what_a_snapshot_cannot_hold_stays() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    {
        let mut state = fake.state();
        let profile = state.named("Wired connection 1");
        let key = Value::bytes(b"a key");
        let settings = &mut profile.settings;
        settings.set_raw("802-1x", "private-key", key);
        settings.set_raw("connection", "gateway-ping-timeout", Value::U32(5));
        profile.disk = Some(profile.settings.clone());
    }
    fake.activate("Wired connection 1", "eth1");
    let before = fingerprint(&fake);
    let snapshot = Snapshot::take(&manager).await.unwrap();
    let text = serde_json::to_string(&snapshot).unwrap();
    assert!(!text.contains("private-key"), "{text}");
    assert_eq!(plan(&manager, &snapshot).await, (vec![], vec![]));
    set(&manager, "Wired connection 1", "ethernet.mtu", "1400").await;
    assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn changed_profiles_are_used_again_in_one_step() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("another", "eth1"));
    let mut spare = support::automatic("spare", "eth2");
    spare.set("connection.autoconnect", "no").unwrap();
    fake.store(spare);
    let before = fingerprint(&fake);
    let snapshot = Snapshot::take(&manager).await.unwrap();
    set(&manager, "Wired connection 1", "ethernet.mtu", "1400").await;
    set(&manager, "spare", "ethernet.mtu", "1400").await;
    let another = manager.profile("another").await.unwrap();
    manager.activate(&another, None).await.unwrap();
    // Profiles that were not in use come last.
    assert_eq!(
        plan(&manager, &snapshot).await.0,
        [
            "update Wired connection 1 Some(\"eth1\") Keep",
            "update spare None Keep"
        ]
    );
    assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn the_settings_of_generated_profiles_are_restored() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.make_generated("Wired connection 1");
    let snapshot = Snapshot::take(&manager).await.unwrap();
    let profile = manager.profile("Wired connection 1").await.unwrap();
    let mut settings = profile.settings.clone();
    settings.isolate("eth1", cidr("192.0.2.2/24")).unwrap();
    let change = Change::Update {
        profile: Box::new(profile),
        settings,
        storage: Storage::Disk,
        activate_on: None,
    };
    manager.change(&change).await.unwrap();
    assert!(fake.state().named("Wired connection 1").disk.is_some());
    let problems = restore(&manager, &snapshot).await;
    let problem = "\"Wired connection 1\" was only in memory, and is on disk now";
    assert_eq!(problems, [problem]);
    // The file stays, as netplan would rewrite all of its files. It has the old settings.
    let saved = &snapshot.profiles.iter();
    let saved = saved.clone().find(|one| one.id == "Wired connection 1");
    let disk = fake.state().named("Wired connection 1").disk.clone();
    assert_eq!(disk.as_ref(), saved.map(|saved| &saved.settings));
    assert_eq!(fake.state().netplan_rewrites, 0);

    // A profile that was on disk goes back there.
    let snapshot = {
        let profile = manager.profile("Wired connection 1").await.unwrap();
        let on_disk = manager.update(&profile, &profile.settings, Storage::Disk);
        on_disk.await.unwrap();
        Snapshot::take(&manager).await.unwrap()
    };
    let before = fingerprint(&fake);
    let profile = manager.profile("Wired connection 1").await.unwrap();
    let mut settings = profile.settings.clone();
    settings.set("ethernet.mtu", "1400").unwrap();
    let in_memory = manager.update(&profile, &settings, Storage::Memory).await;
    manager.apply(&in_memory.unwrap()).await.unwrap();
    assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn adapters_without_a_link_are_not_down() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    let spare = manager.profile("spare").await.unwrap();
    for (carrier, changes) in [(false, &[][..]), (true, &["disconnect eth2 true"])] {
        fake.state().device("eth2").carrier = carrier;
        let snapshot = Snapshot::take(&manager).await.unwrap();
        assert_eq!(snapshot.down.contains("eth2"), carrier);
        fake.state().device("eth2").carrier = true;
        manager.activate(&spare, None).await.unwrap();
        assert_eq!(plan(&manager, &snapshot).await.0, changes);
        manager.disconnect("eth2").await.unwrap();
        manager.set_autoconnect("eth2", true).await.unwrap();
    }
}

#[tokio::test]
async fn adapters_can_be_used_by_themselves_as_before() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    for usable in [true, false] {
        fake.state().device("eth2").autoconnect = usable;
        let before = fingerprint(&fake);
        let snapshot = Snapshot::take(&manager).await.unwrap();
        add(&manager, support::automatic("new", "eth2"), "eth2").await;
        assert_eq!(
            plan(&manager, &snapshot).await.0,
            [format!("disconnect eth2 {usable}")]
        );
        assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
        assert_eq!(fake.state().device("eth2").autoconnect, usable);
        assert_eq!(fake.active("eth2"), None);
        delete(&manager, "new").await;
        assert_eq!(fingerprint(&fake), before);
    }
    // Also if they are still down.
    for usable in [true, false] {
        fake.state().device("eth2").autoconnect = usable;
        let mut snapshot = Snapshot::take(&manager).await.unwrap();
        fake.state().device("eth2").autoconnect = !usable;
        assert_eq!(
            plan(&manager, &snapshot).await.0,
            [format!("disconnect eth2 {usable}")]
        );
        assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
        assert_eq!(fake.state().device("eth2").autoconnect, usable);
        let now = Snapshot::take(&manager).await.unwrap();
        assert_eq!(snapshot.diff(&now), []);
        // Files that are older do not say it.
        snapshot.usable = None;
        fake.state().device("eth2").autoconnect = !usable;
        assert_eq!(plan(&manager, &snapshot).await.0, [""; 0]);
    }
}

#[tokio::test]
async fn adapters_that_were_not_known_to_be_idle_are_named() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().device("eth2").carrier = false;
    let snapshot = Snapshot::take(&manager).await.unwrap();
    assert_eq!(plan(&manager, &snapshot).await, (vec![], vec![]));
    fake.state().device("eth2").carrier = true;
    assert_eq!(plan(&manager, &snapshot).await, (vec![], vec![]));
    add(&manager, support::automatic("new", "eth2"), "eth2").await;
    let problem = "eth2 uses \"new\", which it did not use then".to_owned();
    assert_eq!(plan(&manager, &snapshot).await, (vec![], vec![problem]));
    // Others can do what they want.
    delete(&manager, "new").await;
    fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
    assert_eq!(plan(&manager, &snapshot).await, (vec![], vec![]));
}

#[tokio::test]
async fn adapters_that_others_configured_are_named() {
    let problem = "eth2 was not configured by NetworkManager, which cannot be put back";
    for step in ["nothing", "used", "down", "gone"] {
        let fake = Fake::new();
        let manager = fake.manager().await;
        fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
        let snapshot = Snapshot::take(&manager).await.unwrap();
        let others = snapshot.others.iter().flatten();
        assert_eq!(others.collect::<Vec<_>>(), ["eth2"]);
        match step {
            "used" => add(&manager, support::automatic("new", "eth2"), "eth2").await,
            "down" => manager.disconnect("eth2").await.unwrap(),
            "gone" => {
                let mut state = fake.state();
                state.devices.retain(|device| device.interface != "eth2");
            }
            _ => {}
        }
        let problems = match step {
            "nothing" => vec![],
            _ => vec![problem.to_owned()],
        };
        assert_eq!(plan(&manager, &snapshot).await, (vec![], problems.clone()));
        let now = Snapshot::take(&manager).await.unwrap();
        assert_eq!(snapshot.diff(&now).is_empty(), problems.is_empty());
    }
}

#[tokio::test]
async fn secrets_that_were_to_be_changed_are_named() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut snapshot = Snapshot::take(&manager).await.unwrap();
    assert_eq!(snapshot.secrets_of, None);
    let home = manager.profile("home").await.unwrap();
    let mut settings = home.settings.clone();
    settings.set("wifi-security.psk", "another one").unwrap();
    let change = Change::Update {
        profile: Box::new(home.clone()),
        settings,
        storage: Storage::Keep,
        activate_on: None,
    };
    assert_eq!(change.replaces_secrets_of(), Some(&*home.uuid));
    snapshot.secrets_of = Some([home.uuid].into());
    let problem = "the password of \"home\" can be the changed one, as passwords are not stored";
    assert_eq!(
        plan(&manager, &snapshot).await,
        (vec![], vec![problem.to_owned()])
    );
    // It is not asked for twice.
    delete(&manager, "home").await;
    let problem = "\"home\" was deleted, and its password with it";
    assert_eq!(
        plan(&manager, &snapshot).await,
        (vec![], vec![problem.to_owned()])
    );
}

#[tokio::test]
async fn where_profiles_were_is_restored_without_other_changes() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let id = "Wired connection 1";
    let store = async |storage| {
        let profile = manager.profile(id).await.unwrap();
        let stored = manager.update(&profile, &profile.settings, storage).await;
        stored.unwrap();
    };
    // NetworkManager made it, and it was stored on disk.
    fake.make_generated(id);
    let generated = Snapshot::take(&manager).await.unwrap();
    store(Storage::Disk).await;
    let problem = format!("{id:?} was only in memory, and is on disk now");
    assert_eq!(
        plan(&manager, &generated).await,
        (vec![], vec![problem.clone()])
    );

    // It was on disk, and is only in memory now.
    let before = fingerprint(&fake);
    let on_disk = Snapshot::take(&manager).await.unwrap();
    store(Storage::Memory).await;
    assert_eq!(
        plan(&manager, &on_disk).await.0,
        [format!("update {id} None Disk")]
    );
    assert_eq!(restore(&manager, &on_disk).await, [""; 0]);
    assert_eq!(fingerprint(&fake), before);

    // It may have hidden another version on disk, which is gone.
    for in_use in [true, false] {
        store(Storage::Memory).await;
        if !in_use {
            manager.disconnect("eth1").await.unwrap();
        }
        let in_memory = Snapshot::take(&manager).await.unwrap();
        store(Storage::Disk).await;
        assert_eq!(
            plan(&manager, &in_memory).await,
            (vec![], vec![problem.clone()])
        );
        let now = Snapshot::take(&manager).await.unwrap();
        assert_eq!(in_memory.diff(&now).len(), 1);
    }
}

#[tokio::test]
async fn what_cannot_be_used_is_named() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let snapshot = Snapshot::take(&manager).await.unwrap();
    manager.disconnect("eth1").await.unwrap();
    fake.state().device("eth1").carrier = false;
    let (changes, problems) = plan(&manager, &snapshot).await;
    assert_eq!(changes, [""; 0]);
    assert_eq!(
        problems,
        ["\"Wired connection 1\" is not used on eth1: eth1 has no link"]
    );
    // Its profile is restored nevertheless.
    set(&manager, "Wired connection 1", "ethernet.mtu", "1400").await;
    let (changes, problems) = plan(&manager, &snapshot).await;
    assert_eq!(changes, ["update Wired connection 1 None Keep"]);
    assert_eq!(problems.len(), 1);

    fake.state()
        .devices
        .retain(|device| device.interface != "eth1");
    delete(&manager, "Wired connection 1").await;
    let (changes, problems) = plan(&manager, &snapshot).await;
    assert_eq!(changes, [""; 0]);
    assert_eq!(
        problems,
        ["\"Wired connection 1\" was deleted, and there is no adapter eth1 any more"]
    );
}

#[tokio::test]
async fn settings_for_a_while_are_taken_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let before = fingerprint(&fake);
    let snapshot = Snapshot::take(&manager).await.unwrap();
    let (mut settings, version) = manager.applied("eth1").await.unwrap();
    settings.set("ipv6.method", "link-local").unwrap();
    let change = Change::Reapply {
        interface: "eth1".to_owned(),
        settings,
        version,
    };
    manager.change(&change).await.unwrap();
    assert_eq!(
        plan(&manager, &snapshot).await.0,
        ["use Wired connection 1 eth1"]
    );
    assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
    assert_eq!(fingerprint(&fake), before);
}

#[tokio::test]
async fn attributes_of_routes_are_compared() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let routes = |table: &str| format!("198.51.100.0/24 via 192.0.2.1 table {table}");
    let id = "Wired connection 1";
    set(&manager, id, "ipv4.routes", &routes("100")).await;
    let before = fingerprint(&fake);
    let snapshot = Snapshot::take(&manager).await.unwrap();
    set(&manager, id, "ipv4.routes", &routes("200")).await;
    let now = Snapshot::take(&manager).await.unwrap();
    assert_eq!(snapshot.diff(&now).len(), 1);
    assert_eq!(restore(&manager, &snapshot).await, [""; 0]);
    assert_eq!(fingerprint(&fake), before);
}
