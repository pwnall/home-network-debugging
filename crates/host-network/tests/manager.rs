//! The library against a fake NetworkManager.

mod support;

use host_network::manager::{Applied, Storage};
use host_network::{Error, Settings};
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
