//! Setting up the adapters of the layout, against a fake NetworkManager.

mod support;

use host_network::layout::{Plan, Port};
use host_network::manager::{Applied, Profile, Storage};
use host_network::{Change, Manager, Settings};
use support::{Fake, cidr};

fn port(interface: &str) -> Port {
    Port {
        role: "eth-main".to_owned(),
        interface: interface.to_owned(),
        address: cidr("192.0.2.2/24"),
        leads_to: None,
        device: None,
    }
}

async fn plan_with(manager: &Manager, port: &Port, missing: &[String]) -> Plan {
    let devices = manager.devices().await.unwrap();
    let device = devices
        .iter()
        .find(|device| device.interface == port.interface);
    let applied = match device {
        Some(device) if device.active.is_some() => {
            Some(manager.applied(&port.interface).await.unwrap().0)
        }
        _ => None,
    };
    let profiles = manager.profiles().await.unwrap();
    port.plan(device, &profiles, applied.as_ref(), missing)
        .unwrap()
}

async fn plan(manager: &Manager, port: &Port) -> Plan {
    plan_with(manager, port, &[]).await
}

/// Makes the change that a plan asks for.
async fn follow(manager: &Manager, port: &Port) -> Applied {
    let interface = port.interface.clone();
    let change = match plan(manager, port).await {
        Plan::Update {
            profile,
            settings,
            in_use,
            ..
        } => Change::Update {
            profile,
            settings,
            storage: Storage::Disk,
            activate_on: (!in_use).then_some(interface),
        },
        Plan::Apply { profile, .. } => Change::Activate { profile, interface },
        Plan::Add(settings) => Change::Add {
            settings,
            storage: Storage::Disk,
            activate_on: Some(interface),
        },
        other => panic!("{other:?}"),
    };
    manager.change(&change).await.unwrap().applied
}

/// Changes a stored profile, but not the adapter.
async fn store(manager: &Manager, id: &str, name: &str, value: &str) {
    let profile = manager.profile(id).await.unwrap();
    let mut settings = profile.settings.clone();
    settings.set(name, value).unwrap();
    let updated = manager.update(&profile, &settings, Storage::Keep).await;
    updated.unwrap();
}

#[tokio::test]
async fn ports_are_set_up_once() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth1");
    let Plan::Update { diffs, in_use, .. } = plan(&manager, &port).await else {
        panic!("eth1 has a profile");
    };
    assert!(diffs.iter().any(|diff| diff.name == "ipv4.method"));
    assert!(in_use);
    follow(&manager, &port).await;
    assert_eq!(plan(&manager, &port).await, Plan::Nothing);
    // Somebody changes the adapter, but not the profile.
    let (mut settings, version) = manager.applied("eth1").await.unwrap();
    settings.set("ipv6.method", "link-local").unwrap();
    manager
        .reapply_with("eth1", &settings, version)
        .await
        .unwrap();
    let Plan::Apply { diffs, reasons, .. } = plan(&manager, &port).await else {
        panic!("the profile is right");
    };
    assert_eq!(diffs[0].name, "ipv6.method");
    assert_eq!(reasons, [""; 0]);
    assert_eq!(follow(&manager, &port).await, Applied::Reapplied);
    assert_eq!(plan(&manager, &port).await, Plan::Nothing);
}

#[tokio::test]
async fn ports_without_a_profile_get_one() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth2");
    assert!(matches!(plan(&manager, &port).await, Plan::Add(_)));
    follow(&manager, &port).await;
    assert_eq!(fake.active("eth2").as_deref(), Some("eth-main"));
    assert_eq!(plan(&manager, &port).await, Plan::Nothing);
    assert_eq!(plan(&manager, &self::port("eth7")).await, Plan::NoAdapter);
    fake.state().device("eth2").managed = false;
    assert_eq!(plan(&manager, &port).await, Plan::Unmanaged);
}

#[tokio::test]
async fn what_others_configured_is_no_profile_to_change() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth2");
    fake.add_external("eth2", 1, support::automatic("made by others", "eth2"));
    assert!(matches!(plan(&manager, &port).await, Plan::Add(_)));
    // Nor if the adapter does not use it.
    let active = fake.state().device("eth2").active.take();
    assert!(matches!(plan(&manager, &port).await, Plan::Add(_)));
    fake.state().device("eth2").active = active;
    fake.store(support::automatic("spare", "eth2"));
    let Plan::Update {
        profile, in_use, ..
    } = plan(&manager, &port).await
    else {
        panic!("there is a profile");
    };
    assert_eq!((profile.id.as_str(), in_use), ("spare", false));
    follow(&manager, &port).await;
    assert_eq!(fake.active("eth2").as_deref(), Some("spare"));
    assert_eq!(plan(&manager, &port).await, Plan::Nothing);
}

#[tokio::test]
async fn profiles_that_cannot_be_read_are_not_taken_for_missing() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().named("Wired connection 1").unreadable = true;
    let unreadable = Plan::Unreadable {
        profile: "Wired connection 1".to_owned(),
    };
    let port = port("eth1");
    assert_eq!(plan(&manager, &port).await, unreadable);
    // Not even if there is another one.
    fake.store(support::automatic("spare", "eth1"));
    assert_eq!(plan(&manager, &port).await, unreadable);
}

#[tokio::test]
async fn the_profile_that_is_preferred_is_changed() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth2");
    let add = |id: &str, priority: &str, used: u64| {
        let mut settings = support::automatic(id, "eth2");
        settings
            .set("connection.autoconnect-priority", priority)
            .unwrap();
        let used = host_network::value::Value::U64(used);
        settings.set_raw("connection", "timestamp", used);
        fake.store(settings);
    };
    let wanted = async || match plan(&manager, &port).await {
        Plan::Update { profile, .. } => profile.id,
        other => panic!("{other:?}"),
    };
    add("later", "0", 2);
    add("earlier", "0", 1);
    assert_eq!(wanted().await, "later");
    add("better", "5", 0);
    assert_eq!(wanted().await, "better");
}

#[tokio::test]
async fn stored_profiles_are_changed_and_used() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut old = support::automatic("old", "eth2");
    old.set("connection.autoconnect", "no").unwrap();
    old.set("ipv6.may-fail", "no").unwrap();
    fake.store(old);
    let port = port("eth2");
    let Plan::Update { in_use, .. } = plan(&manager, &port).await else {
        panic!("eth2 has a profile");
    };
    assert!(!in_use);
    assert_eq!(follow(&manager, &port).await, Applied::Reactivated);
    assert_eq!(fake.active("eth2").as_deref(), Some("old"));
    assert_eq!(plan(&manager, &port).await, Plan::Nothing);
    manager.disconnect("eth2").await.unwrap();
    let Plan::Apply { diffs, reasons, .. } = plan(&manager, &port).await else {
        panic!("the profile is right");
    };
    assert!(diffs.is_empty() && reasons.is_empty());
    follow(&manager, &port).await;
    assert_eq!(plan(&manager, &port).await, Plan::Nothing);
}

#[tokio::test]
async fn what_stays_until_a_profile_is_used_again_is_no_reason() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth1");
    store(
        &manager,
        "Wired connection 1",
        "connection.autoconnect",
        "no",
    )
    .await;
    let profile = manager.profile("Wired connection 1").await.unwrap();
    manager.activate(&profile, None).await.unwrap();
    assert_eq!(follow(&manager, &port).await, Applied::Reapplied);
    // NetworkManager keeps that it does not use the profile by itself.
    assert!(!fake.applied("eth1").autoconnect());
    assert_eq!(plan(&manager, &port).await, Plan::Nothing);
}

#[tokio::test]
async fn what_others_did_to_the_adapter_is_a_reason() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth1");
    follow(&manager, &port).await;
    let wrong = ["eth1 has a default route for IPv4".to_owned()];
    let Plan::Apply { diffs, reasons, .. } = plan_with(&manager, &port, &wrong).await else {
        panic!("the adapter is not right");
    };
    assert_eq!(diffs, []);
    assert_eq!(reasons, wrong);
    // An adapter that is not in use lacks everything.
    manager.disconnect("eth1").await.unwrap();
    let Plan::Apply { reasons, .. } = plan_with(&manager, &port, &wrong).await else {
        panic!("the adapter is not in use");
    };
    assert_eq!(reasons, [""; 0]);
}

#[tokio::test]
async fn profiles_that_win_after_a_restart_are_found() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let port = port("eth1");
    follow(&manager, &port).await;
    let rival = async || {
        let device = manager.device("eth1").await.unwrap();
        let profiles: Vec<Profile> = manager.profiles().await.unwrap();
        let right = profiles.iter().find(|one| one.id == "Wired connection 1");
        let rival = port.rival(&device, right.unwrap(), &profiles);
        rival.map(|rival| rival.id.clone())
    };
    let add = |id: &str, interface: &str, priority: &str| {
        let mut settings = support::automatic(id, interface);
        settings
            .set("connection.autoconnect-priority", priority)
            .unwrap();
        fake.store(settings);
    };
    add("the same", "eth1", "0");
    add("another adapter", "eth2", "100");
    assert_eq!(rival().await, None);
    add("only by hand", "eth1", "100");
    store(&manager, "only by hand", "connection.autoconnect", "no").await;
    add("another address", "", "100");
    {
        let mut state = fake.state();
        let settings: &mut Settings = &mut state.named("another address").settings;
        let mac = host_network::value::Value::bytes(&[2, 0, 0, 0, 0, 9]);
        settings.set_raw("802-3-ethernet", "mac-address", mac);
    }
    assert_eq!(rival().await, None);
    add("for any adapter", "", "5");
    assert_eq!(rival().await.as_deref(), Some("for any adapter"));
    add("better", "eth1", "6");
    assert_eq!(rival().await.as_deref(), Some("better"));
}
