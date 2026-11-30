//! The library against a fake NetworkManager.

mod support;

use host_network::manager::{Applied, Storage};
use host_network::{Change, Error, Manager, Settings};
use support::{Fake, cidr};

#[tokio::test]
async fn adapters_and_profiles_are_read() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let overview = manager.overview().await.unwrap();
    assert_eq!(
        (overview.state, overview.connectivity),
        ("connected", "full")
    );
    assert_eq!(overview.permissions["network-control"], "yes");
    let devices = manager.devices().await.unwrap();
    let names: Vec<_> = devices
        .iter()
        .map(|device| {
            let active = device
                .active
                .as_ref()
                .map_or("nothing", |active| active.id.as_str());
            format!("{} {} {active}", device.interface, device.kind)
        })
        .collect();
    assert_eq!(
        names,
        [
            "eth1 ethernet Wired connection 1",
            "eth2 ethernet nothing",
            "wlan0 wifi home"
        ]
    );
    assert_eq!(devices[2].wifi_mbps, Some(1201.0));
    let profile = manager.profile("home").await.unwrap();
    assert_eq!(profile.settings.ssid().unwrap(), b"network");
    assert!(manager.profile(&profile.uuid).await.is_ok());
}

#[tokio::test]
async fn names_have_to_be_unambiguous() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let missing = manager.profile("missing").await.unwrap_err();
    assert!(matches!(missing, Error::NoSuchProfile(_)), "{missing}");
    fake.store(support::automatic("Wired connection 1", "eth2"));
    let ambiguous = manager.profile("Wired connection 1").await.unwrap_err();
    assert!(
        matches!(ambiguous, Error::AmbiguousProfile(_)),
        "{ambiguous}"
    );
    let missing = manager.device("eth7").await.unwrap_err();
    assert!(matches!(missing, Error::NoSuchAdapter(_)), "{missing}");
}

#[tokio::test]
async fn stored_settings_reach_the_adapter() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let profile = manager.profile("Wired connection 1").await.unwrap();
    let mut settings = profile.settings.clone();
    settings.isolate("eth1", cidr("192.0.2.2/24")).unwrap();
    let updated = manager
        .update(&profile, &settings, Storage::Disk)
        .await
        .unwrap();
    assert_eq!(updated.settings.addresses(), [cidr("192.0.2.2/24")]);
    assert_eq!(fake.applied("eth1").addresses(), []);
    assert_eq!(manager.apply(&updated).await.unwrap(), Applied::Reapplied);
    assert_eq!(fake.applied("eth1").addresses(), [cidr("192.0.2.2/24")]);
    assert_eq!(fake.calls(), ["update Wired connection 1", "reapply eth1"]);
}

#[tokio::test]
async fn what_cannot_be_reapplied_is_activated_again() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let profile = manager.profile("home").await.unwrap();
    let mut settings = profile.settings.clone();
    settings.set("wifi.powersave", "disable").unwrap();
    let updated = manager
        .update(&profile, &settings, Storage::Disk)
        .await
        .unwrap();
    assert_eq!(manager.apply(&updated).await.unwrap(), Applied::Reactivated);
    assert_eq!(fake.calls(), ["update home", "activate home on wlan0"]);
    // The password was not part of the settings that were read.
    let stored = fake.settings("home").unwrap();
    assert!(stored.raw("802-11-wireless-security", "psk").is_some());
}

#[tokio::test]
async fn profiles_that_are_not_in_use_stay_so() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    let profile = manager.profile("spare").await.unwrap();
    assert_eq!(manager.apply(&profile).await.unwrap(), Applied::NotActive);
    assert_eq!(fake.calls(), [""; 0]);
}

#[tokio::test]
async fn what_profiles_are_made_for_is_known() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let flags = async |id: &str| {
        let profile = manager.profile(id).await.unwrap();
        let flags = [profile.in_memory, profile.generated];
        (flags, profile.volatile, profile.external)
    };
    let of_others = support::external("lo", "lo", "loopback");
    fake.add_external("lo", 32, of_others);
    assert_eq!(flags("lo").await, ([true, true], true, true));
    assert!(manager.profile("lo").await.unwrap().is_passing());
    assert_eq!(flags("home").await, ([false, false], false, false));
    assert_eq!(
        manager.profile("home").await.unwrap().storage(),
        Storage::Keep
    );
    fake.make_generated("Wired connection 1");
    let generated = manager.profile("Wired connection 1").await.unwrap();
    assert_eq!(
        flags("Wired connection 1").await,
        ([true, true], false, false)
    );
    // NetworkManager would make it anew after a restart.
    assert_eq!(generated.storage(), Storage::Disk);
    // Others are just gone then.
    fake.state().named("home").in_memory = true;
    let in_memory = manager.profile("home").await.unwrap();
    assert_eq!(in_memory.storage(), Storage::Disk);
}

#[tokio::test]
async fn profiles_of_other_users_are_left_out() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    assert_eq!(manager.unreadable_profiles().await.unwrap(), 0);
    fake.state().named("home").unreadable = true;
    let names = async || -> Vec<String> {
        let profiles = manager.profiles().await.unwrap().into_iter();
        profiles.map(|profile| profile.id).collect()
    };
    assert_eq!(names().await, ["Wired connection 1"]);
    assert_eq!(manager.unreadable_profiles().await.unwrap(), 1);
    let error = manager.profile("home").await.unwrap_err();
    assert!(matches!(error, Error::NoSuchProfile(_)), "{error}");
    // This is not what it looks like if there are no profiles.
    fake.state().named("Wired connection 1").unreadable = true;
    let error = manager.profiles().await.unwrap_err();
    assert!(matches!(error, Error::Denied { .. }), "{error}");
    assert!(manager.unreadable_profiles().await.is_err());
}

#[tokio::test]
async fn profiles_stay_where_they_are_unless_told() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    for (storage, in_memory, on_disk) in [
        (Storage::Keep, false, true),
        (Storage::Memory, true, true),
        (Storage::Keep, true, true),
        (Storage::Disk, false, true),
    ] {
        let profile = manager.profile("home").await.unwrap();
        let updated = manager.update(&profile, &profile.settings, storage).await;
        assert_eq!(updated.unwrap().in_memory, in_memory, "{storage:?}");
        let disk = fake.state().named("home").disk.is_some();
        assert_eq!(disk, on_disk, "{storage:?}");
    }
}

/// Changes a property of a profile without a guard.
async fn set(manager: &Manager, id: &str, name: &str, value: &str) -> host_network::Result<()> {
    let profile = manager.profile(id).await?;
    let mut settings = profile.settings.clone();
    settings.set(name, value)?;
    let change = Change::Update {
        profile: Box::new(profile),
        settings,
        storage: Storage::Keep,
        activate_on: None,
    };
    manager.change(&change).await?;
    Ok(())
}

#[tokio::test]
async fn properties_can_be_set_back() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    for (id, name, other, default) in [
        ("home", "connection.metered", "yes", "unknown"),
        ("home", "connection.mdns", "yes", "default"),
        ("home", "wifi.powersave", "disable", "default"),
        ("home", "wifi-security.pmf", "optional", "default"),
        ("home", "ipv4.dhcp-send-hostname", "no", "default"),
        ("home", "ipv4.ignore-auto-routes", "yes", "no"),
        ("home", "ipv6.ignore-auto-routes", "yes", "no"),
        ("home", "ipv6.dns-priority", "5", "0"),
        ("home", "ipv6.route-table", "100", "0"),
        ("home", "ipv6.addr-gen-mode", "eui64", "default"),
        ("home", "ipv6.ip6-privacy", "disabled", "unknown"),
        ("Wired connection 1", "ethernet.mtu", "1400", "0"),
        ("Wired connection 1", "ethernet.auto-negotiate", "yes", "no"),
        ("Wired connection 1", "connection.autoconnect", "no", "yes"),
        (
            "Wired connection 1",
            "connection.autoconnect-priority",
            "5",
            "0",
        ),
    ] {
        for value in [other, default, other, ""] {
            let result = set(&manager, id, name, value).await;
            assert!(result.is_ok(), "{name}={value}: {result:?}");
            let now = fake.settings(id).unwrap().get(name).unwrap();
            assert_eq!(now.as_deref() == Some(other), value == other, "{name}");
        }
    }
}

#[tokio::test]
async fn what_goes_away_with_a_family_is_not_expected() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let id = "Wired connection 1";
    for family in ["ipv4", "ipv6"] {
        let (may_fail, method) = (format!("{family}.may-fail"), format!("{family}.method"));
        set(&manager, id, &may_fail, "no").await.unwrap();
        set(&manager, id, &method, "disabled").await.unwrap();
        let now = fake.settings(id).unwrap();
        assert_eq!(now.get(&may_fail).unwrap(), None);
        set(&manager, id, &method, "auto").await.unwrap();
    }
}

#[tokio::test]
async fn hardware_addresses_can_be_changed_and_cleared() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    for (id, name) in [
        ("home", "wifi.cloned-mac-address"),
        ("Wired connection 1", "ethernet.cloned-mac-address"),
    ] {
        for value in [
            "02:00:00:00:00:0a",
            "02:00:00:00:00:0B",
            "random",
            "permanent",
            "02:00:00:00:00:0c",
            "",
        ] {
            let result = set(&manager, id, name, value).await;
            assert!(result.is_ok(), "{name}={value}: {result:?}");
            let now = fake.settings(id).unwrap().get(name).unwrap();
            let wanted = match value.contains(':') {
                true => value.to_uppercase(),
                false => value.to_owned(),
            };
            assert_eq!(now.unwrap_or_default(), wanted, "{name}");
        }
    }
}

#[tokio::test]
async fn keys_that_are_no_secrets_do_not_get_in_the_way() {
    use host_network::value::Value;
    let fake = Fake::new();
    let manager = fake.manager().await;
    {
        // NetworkManager sends these.
        let mut state = fake.state();
        let settings = &mut state.named("Wired connection 1").settings;
        let file = Value::bytes(b"file:///a/key.pem\0");
        settings.set_raw("802-1x", "private-key", file);
        settings.set_raw("connection", "gateway-ping-timeout", Value::U32(5));
    }
    let before = fake.settings("Wired connection 1").unwrap();
    set(&manager, "Wired connection 1", "ethernet.mtu", "1400")
        .await
        .unwrap();
    set(&manager, "Wired connection 1", "ethernet.mtu", "")
        .await
        .unwrap();
    let now = fake.settings("Wired connection 1").unwrap();
    assert_eq!(now.diff(&before), []);
}

#[tokio::test]
async fn activations_can_be_waited_for() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    let profile = manager.profile("spare").await.unwrap();
    let activation = manager.request_activation(&profile, None).await.unwrap();
    assert_eq!(fake.calls(), ["activate spare on eth2"]);
    let device = manager.wait_for(&activation).await.unwrap();
    assert!(device.active.unwrap().up);
    fake.state().device("eth2").carrier = false;
    assert!(manager.request_activation(&profile, None).await.is_err());
}

#[tokio::test]
async fn changed_profiles_can_be_used_by_themselves() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    let spare = manager.profile("spare").await.unwrap();
    let updated = manager.update(&spare, &spare.settings, Storage::Keep).await;
    updated.unwrap();
    assert_eq!(fake.active("eth2").as_deref(), Some("spare"));
}

#[tokio::test]
async fn adapters_can_be_made_available_again() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    manager.disconnect("eth1").await.unwrap();
    assert!(!manager.device("eth1").await.unwrap().autoconnect);
    manager.set_autoconnect("eth1", true).await.unwrap();
    assert!(manager.device("eth1").await.unwrap().autoconnect);
}

#[tokio::test]
async fn somebody_elses_change_is_not_overwritten() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let profile = manager.profile("home").await.unwrap();
    manager
        .update(&profile, &profile.settings, Storage::Disk)
        .await
        .unwrap();
    let again = manager
        .update(&profile, &profile.settings, Storage::Disk)
        .await;
    assert!(again.unwrap_err().chain().contains("somebody else"));
}

#[tokio::test]
async fn an_adapter_that_does_not_come_up_is_an_error() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.store(support::automatic("spare", "eth2"));
    fake.state().unusable.push("spare".to_owned());
    let profile = manager.profile("spare").await.unwrap();
    let error = manager.activate(&profile, None).await.unwrap_err();
    let Error::NotActivated { interface, why, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(
        (interface.as_str(), why.as_str()),
        ("eth2", "no address could be had")
    );
}

#[tokio::test]
async fn missing_rights_are_told_apart() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    fake.state().denied.push("Update2");
    let profile = manager.profile("home").await.unwrap();
    let error = manager
        .update(&profile, &profile.settings, Storage::Disk)
        .await;
    assert!(matches!(error, Err(Error::Denied { .. })), "{error:?}");
}

#[tokio::test]
async fn profiles_come_and_go() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let mut settings = Settings::ethernet("new", "eth2").unwrap();
    settings.isolate("eth2", cidr("198.51.100.2/24")).unwrap();
    let added = manager.add(&settings, Storage::Memory).await.unwrap();
    assert!(added.in_memory);
    assert_eq!(added.settings.diff(&settings), []);
    let device = manager.activate(&added, None).await.unwrap();
    assert_eq!(device.interface, "eth2");
    assert_eq!(fake.active("eth2").as_deref(), Some("new"));
    manager.delete(&added).await.unwrap();
    assert_eq!(fake.active("eth2"), None);
    assert!(manager.profile("new").await.is_err());
}

#[tokio::test]
async fn an_adapter_can_have_other_settings_for_a_while() {
    let fake = Fake::new();
    let manager = fake.manager().await;
    let (mut settings, version) = manager.applied("eth1").await.unwrap();
    settings.set("ipv6.method", "link-local").unwrap();
    manager
        .reapply_with("eth1", &settings, version)
        .await
        .unwrap();
    assert_eq!(
        fake.applied("eth1").get("ipv6.method").unwrap().unwrap(),
        "link-local"
    );
    let stored = fake.settings("Wired connection 1").unwrap();
    assert_eq!(stored.get("ipv6.method").unwrap().unwrap(), "auto");
    manager.reapply("eth1").await.unwrap();
    assert_eq!(
        fake.applied("eth1").get("ipv6.method").unwrap().unwrap(),
        "auto"
    );
}
