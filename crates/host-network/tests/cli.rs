//! The tool against a fake NetworkManager. The kernel is the real one, of which only the loopback adapter is
//! known. So the fake has an adapter of that name for what has to have an effect.

mod support;

use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use host_network::Settings;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use support::cidr;
use support::rig::{LAYOUT, Rig, loopback};
use tokio::sync::oneshot;

fn send(signal: Signal, process: u32) {
    let process = Pid::from_raw(process.try_into().unwrap());
    kill(process, signal).unwrap();
}

/// Whether a signal is in one of the masks that the kernel has for a process.
fn has_signal(process: &str, mask: &str, signal: Signal) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{process}/status")).unwrap();
    let mut lines = status.lines();
    let mask = lines.find_map(|line| line.strip_prefix(mask)).unwrap();
    let mask = u64::from_str_radix(mask.trim_start_matches(':').trim(), 16).unwrap();
    mask >> (signal as i32 - 1) & 1 == 1
}

fn text(value: &serde_json::Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("{value}"))
}

/// How the steps of a command ended.
fn outcomes(document: &serde_json::Value) -> Vec<&str> {
    let steps = document["steps"].as_array().unwrap();
    steps.iter().map(|step| text(&step["outcome"])).collect()
}

#[tokio::test]
async fn profiles_are_listed_without_passwords() {
    let rig = Rig::new().await;
    let shown = rig.good(&["profiles", "list"]).await;
    assert!(shown.contains("Wired connection 1  ethernet"), "{shown}");
    let (_, json) = rig.json(&["profiles", "list"]).await;
    assert_eq!(json.as_array().unwrap().len(), 2);
    assert!(!json.to_string().contains("the password"));
    let (_, one) = rig.json(&["profiles", "show", "wlan0"]).await;
    assert_eq!(one["settings"]["wifi.ssid"], "network");
    assert!(json.as_array().unwrap().contains(&one));
    let shown = rig.good(&["profiles", "show", "wlan0"]).await;
    assert!(shown.contains("wifi.ssid = network"), "{shown}");
    assert!(!shown.contains("the password"), "{shown}");
}

#[tokio::test]
async fn dry_runs_change_nothing() {
    let rig = Rig::new().await;
    rig.fake.store(support::automatic("spare", "aaeth2"));
    for arguments in [
        &["set", "aaeth1", "ipv6.method=disabled", "--dry-run"][..],
        &[
            "set",
            "aaeth1",
            "ipv6.method=disabled",
            "--temporary",
            "--dry-run",
        ],
        &["apply", "--dry-run"],
        &["use", "spare", "--dry-run"],
        &["disconnect", "aaeth1", "--dry-run"],
        &["wifi", "use", "backup-wifi", "--dry-run"],
    ] {
        let shown = rig.good(arguments).await;
        assert!(shown.starts_with("Would "), "{shown}");
        let (good, json) = rig.json(arguments).await;
        assert!(good && json["dry_run"] == true, "{json}");
        assert!(outcomes(&json).iter().all(|outcome| *outcome == "planned"));
    }
    assert_eq!(rig.fake.calls(), [""; 0]);
    assert_eq!(rig.stored(), [""; 0].map(PathBuf::from));
}

#[tokio::test]
async fn mistakes_change_nothing() {
    let rig = Rig::new().await;
    for (arguments, wanted) in [
        (
            &["set", "aaeth1", "ipv4.method=static"][..],
            "it takes auto, manual",
        ),
        (
            &["set", "aaeth1", "ip4.method=auto"],
            "Similar ones: ipv4.method",
        ),
        (
            &["set", "aaeth1", "ipv4.method"],
            "not of the form NAME=VALUE",
        ),
        (&["set", "eth7", "ipv4.method=auto"], "there is no profile"),
        (
            &["set", "aaeth2", "ipv4.method=auto"],
            "aaeth2 does not use a profile",
        ),
        (
            &["set", "eth-spare", "ipv4.method=auto"],
            "aaeth2 does not use a profile",
        ),
        (
            &["set", "home", "wifi-security.psk=secret", "--temporary"],
            "a secret cannot be changed with --temporary",
        ),
        (
            &[
                "set",
                "aaeth1",
                "ipv6.method=disabled",
                "--ignore",
                "rooter",
            ],
            "\"rooter\" is not watched anyway. These are: switch, IPv4, IPv6, DNS",
        ),
        (
            &[
                "set",
                "aaeth1",
                "ipv6.method=disabled",
                "--check",
                "127.0.0.1:9",
                "--ignore",
                "127.0.0.1:9",
            ],
            "there is nothing to watch",
        ),
        (&["apply", "eth-nothing"], "has no \"eth-nothing\""),
        (&["use", "nothing"], "there is no profile"),
        (&["disconnect", "eth7"], "there is no network adapter"),
        (&["wifi", "use", "nothing"], "no WiFi network"),
        (&["wifi", "off"], "--yes"),
        (&["profiles", "delete", "home"], "--yes"),
        (
            &["profiles", "delete", "home"],
            "Netplan rewrites all files",
        ),
        (&["profiles", "restore", "--last"], "no change was made yet"),
    ] {
        let error = rig.bad(arguments).await;
        assert!(error.contains(wanted), "{arguments:?}: {error}");
    }
    assert_eq!(rig.fake.calls(), [""; 0]);
    assert_eq!(rig.stored(), [""; 0].map(PathBuf::from));
}

#[tokio::test]
async fn errors_are_not_taken_for_others() {
    let rig = Rig::new().await;
    rig.fake.state().failing.insert("GetDevices", 1);
    let error = rig.bad(&["set", "aaeth1", "ipv6.method=disabled"]).await;
    assert!(error.contains("it failed"), "{error}");
    assert!(!error.contains("there is no profile"), "{error}");
    // Causes are not said twice.
    let output = rig
        .command(&["profiles", "list"])
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus")
        .output()
        .await
        .unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    assert_eq!(error.matches("No such file").count(), 1, "{error}");
}

#[tokio::test]
async fn secrets_are_not_repeated_in_errors() {
    let rig = Rig::new().await;
    rig.fake.state().denied.push("Update2");
    let arguments = [
        "set",
        "home",
        "wifi-security.psk=a new password",
        "--no-guard",
    ];
    let error = rig.bad(&arguments).await;
    assert!(error.contains("does not let this user"), "{error}");
    assert!(!error.contains("a new password"), "{error}");
    let (_, json) = rig.json(&arguments).await;
    assert!(!json.to_string().contains("a new password"), "{json}");
}

#[tokio::test]
async fn ports_are_set_up_and_put_back() {
    let rig = Rig::new().await;
    let shown = rig.good(&["apply", "--no-guard"]).await;
    assert!(
        shown.contains("ipv4.addresses: (not set) -> 192.0.2.2/24"),
        "{shown}"
    );
    assert_eq!(
        rig.fake.applied("aaeth1").addresses(),
        [cidr("192.0.2.2/24")]
    );
    assert_eq!(rig.fake.active("aaeth2").as_deref(), Some("eth-spare"));
    let shown = rig.good(&["apply", "--no-guard"]).await;
    assert_eq!(
        shown,
        "eth-main is as it should be.\neth-spare is as it should be.\n"
    );

    // One file for the whole command, and none for the one that changed nothing.
    let files = rig.stored();
    let [file] = &files[..] else {
        panic!("{files:?}");
    };
    let diff = rig
        .good(&["profiles", "diff", file.to_str().unwrap()])
        .await;
    assert!(diff.contains("eth-spare: added"), "{diff}");
    assert!(
        diff.contains("aaeth2: uses eth-spare instead of nothing"),
        "{diff}"
    );
    for _ in 0..2 {
        // The second time, there is nothing to do. It does not go back to where the first one was.
        let shown = rig
            .good(&["profiles", "restore", "--last", "--no-guard"])
            .await;
        assert!(shown.contains("has the profiles of 20"), "{shown}");
        assert!(
            shown.contains("These profiles came later, and are still there: \"eth-spare\""),
            "{shown}"
        );
        assert_eq!(rig.fake.applied("aaeth1").addresses(), []);
        assert_eq!(rig.fake.active("aaeth2"), None);
    }
    rig.good(&["profiles", "delete", "eth-spare", "--yes"])
        .await;
    let shown = rig
        .good(&["profiles", "restore", file.to_str().unwrap(), "--no-guard"])
        .await;
    assert!(shown.contains("The profiles are as they were."), "{shown}");
}

#[tokio::test]
async fn ports_with_an_unused_profile_are_set_up_at_once() {
    let rig = Rig::new().await;
    let mut spare = support::automatic("spare", "aaeth2");
    spare.set("connection.autoconnect", "no").unwrap();
    rig.fake.store(spare);
    rig.good(&["apply", "eth-spare", "--no-guard"]).await;
    assert_eq!(rig.fake.active("aaeth2").as_deref(), Some("spare"));
    let calls = rig.fake.calls();
    assert_eq!(calls.first().unwrap(), "update spare");
    assert_eq!(calls.last().unwrap(), "activate spare on aaeth2");
}

#[tokio::test]
async fn ports_without_a_link_are_set_up_for_later() {
    for stored in [true, false] {
        let rig = Rig::new().await;
        rig.fake.state().device("aaeth2").carrier = false;
        if stored {
            rig.fake.store(support::automatic("spare", "aaeth2"));
        }
        let shown = rig.bad(&["apply", "eth-spare", "--no-guard"]).await;
        assert!(shown.contains("aaeth2 has no link"), "{shown}");
        let id = if stored { "spare" } else { "eth-spare" };
        let addresses = rig.fake.settings(id).unwrap().addresses();
        assert_eq!(addresses, [cidr("198.51.100.2/24")]);
        let (good, json) = rig.json(&["apply", "eth-spare", "--no-guard"]).await;
        assert!(!good && outcomes(&json).is_empty(), "{json}");
        rig.fake.state().device("aaeth2").carrier = true;
        rig.good(&["apply", "eth-spare", "--no-guard"]).await;
        assert_eq!(rig.fake.active("aaeth2").as_deref(), Some(id));
    }
}

#[tokio::test]
async fn ports_do_not_depend_on_each_other() {
    let rig = Rig::new().await;
    // The kernel has neither adapter, so that both are undone.
    let arguments = rig.guarded(&["apply"]);
    let (good, json) = rig.json(&arguments).await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["undone", "undone"]);
    for (step, interface) in [(0, "aaeth1"), (1, "aaeth2")] {
        let step = &json["steps"][step];
        assert_eq!(step["complete"], true);
        let why = format!("there is no adapter {interface}");
        assert_eq!(step["reason"]["detail"], why.as_str());
    }
    // But not after one that was not undone.
    let rig = Rig::new().await;
    rig.fake
        .state()
        .unusable
        .push("Wired connection 1".to_owned());
    rig.fake.state().device("aaeth1").active = None;
    let (good, json) = rig.json(&["apply", "--no-guard"]).await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["failed"]);
    assert_eq!(rig.fake.settings("eth-spare"), None);
}

#[tokio::test]
async fn ports_without_an_adapter_are_named() {
    let rig = Rig::new().await;
    rig.fake
        .state()
        .devices
        .retain(|device| device.interface != "aaeth1");
    rig.fake.state().device("aaeth2").managed = false;
    let (good, json) = rig.json(&["apply", "--no-guard"]).await;
    assert!(!good);
    assert_eq!(
        json["problems"],
        serde_json::json!([
            "eth-main: there is no adapter aaeth1.",
            "eth-spare: NetworkManager does not manage aaeth2."
        ])
    );
    std::fs::write(rig.file("network.json"), "{}").unwrap();
    let shown = rig.good(&["apply", "--no-guard"]).await;
    assert!(shown.contains("no adapters to set up"), "{shown}");
}

#[tokio::test]
async fn what_the_kernel_does_not_have_is_a_reason() {
    let rig = Rig::with_loopback().await;
    let layout =
        r#"{ "primary": { "eth-main": { "interface": "lo", "ip": "127.0.0.2", "prefix": 8 } } }"#;
    std::fs::write(rig.file("network.json"), layout).unwrap();
    rig.good(&["apply", "--no-guard"]).await;
    let before = rig.fake.calls().len();
    // The profile and what NetworkManager gave the adapter are right, and it is in use.
    let (good, json) = rig.json(&rig.guarded(&["apply"])).await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["undone"], "{json}");
    let what = text(&json["steps"][0]["what"]);
    let reason = "as lo does not have the address 127.0.0.2/8";
    assert!(what.contains(reason), "{what}");
    // The gentle way first.
    let calls = rig.fake.calls().split_off(before);
    assert_eq!(calls, ["reapply lo", "activate loop on lo"]);
}

#[tokio::test]
async fn profiles_that_win_after_a_restart_are_named() {
    let rig = Rig::new().await;
    rig.good(&["apply", "eth-main", "--no-guard"]).await;
    let mut rival = support::automatic("rival", "aaeth1");
    rival.set("connection.autoconnect-priority", "5").unwrap();
    rig.fake.store(rival);
    let shown = rig.good(&["apply", "eth-main", "--no-guard"]).await;
    assert!(
        shown.contains("the profile \"rival\" has a higher priority"),
        "{shown}"
    );
}

#[tokio::test]
async fn the_last_change_can_be_taken_back() {
    let rig = Rig::new().await;
    let method = || rig.fake.applied("aaeth1").get("ipv6.method").unwrap();
    for temporary in [false, true] {
        let set = ["set", "aaeth1", "ipv6.method=disabled", "--no-guard"];
        let more = if temporary { &["--temporary"][..] } else { &[] };
        rig.good(&[&set, more].concat()).await;
        assert_eq!(method().as_deref(), Some("disabled"));
        rig.good(&["profiles", "restore", "--last", "--no-guard"])
            .await;
        assert_eq!(method().as_deref(), Some("auto"));
    }
}

#[tokio::test]
async fn an_undone_change_is_not_the_last_one() {
    let rig = Rig::new().await;
    rig.good(&["set", "wlan0", "ipv6.method=disabled", "--no-guard"])
        .await;
    let files = rig.stored();
    assert_eq!(files.len(), 1);
    let arguments = rig.guarded(&["set", "aaeth1", "ipv6.method=disabled"]);
    let shown = rig.bad(&arguments).await;
    assert!(
        shown.contains("Undone: there is no adapter aaeth1"),
        "{shown}"
    );
    assert_eq!(rig.stored(), files);
}

#[tokio::test]
async fn a_refused_change_without_a_guard_is_not_the_last_one() {
    let rig = Rig::new().await;
    rig.fake.store(support::automatic("spare", "aaeth2"));
    rig.fake.state().device("aaeth2").carrier = false;
    rig.good(&["set", "aaeth1", "ethernet.mtu=1400", "--no-guard"])
        .await;
    let files = rig.stored();
    for (arguments, denied, wanted) in [
        // The user is logged in elsewhere.
        (
            &["set", "aaeth1", "ipv6.method=disabled"][..],
            Some("Update2"),
            "does not let this user",
        ),
        // The address is missing.
        (
            &["set", "aaeth1", "ipv4.method=manual"],
            None,
            "cannot be empty",
        ),
        (&["use", "spare"], None, "no carrier"),
        (
            &["use", "spare", "-i", "eth7"],
            None,
            "there is no network adapter",
        ),
        (
            &["disconnect", "aaeth1"],
            Some("Disconnect"),
            "does not let this user",
        ),
    ] {
        rig.fake.state().denied.extend(denied);
        let before = rig.fake.calls();
        let shown = rig.bad(&[arguments, &["--no-guard"]].concat()).await;
        assert!(shown.contains(wanted), "{shown}");
        assert_eq!(rig.fake.calls(), before);
        assert_eq!(rig.stored(), files, "{arguments:?}");
        rig.fake.state().denied.clear();
    }
    rig.good(&["profiles", "restore", "--last", "--no-guard"])
        .await;
    let mtu = rig.fake.applied("aaeth1").get("ethernet.mtu").unwrap();
    assert_eq!(mtu, None);

    // What was made in part is there to be taken back.
    let files = rig.stored();
    rig.fake.state().denied.push("Reapply");
    let set = ["set", "aaeth1", "ethernet.mtu=1400", "--no-guard"];
    rig.bad(&set).await;
    assert_eq!(rig.stored().len(), files.len() + 1);
    rig.fake.state().denied.clear();
    rig.good(&["profiles", "restore", "--last", "--no-guard"])
        .await;
    let stored = rig.fake.settings("Wired connection 1").unwrap();
    assert_eq!(stored.get("ethernet.mtu").unwrap(), None);
}

#[tokio::test]
async fn a_command_goes_on_after_a_refusal_without_a_guard() {
    let rig = Rig::new().await;
    rig.fake.state().denied.push("Update2");
    let (good, json) = rig.json(&["apply", "--no-guard"]).await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["failed", "made"], "{json}");
    assert_eq!(rig.fake.active("aaeth2").as_deref(), Some("eth-spare"));
}

#[tokio::test]
async fn temporary_settings_do_not_change_the_profile() {
    let rig = Rig::new().await;
    let set = |value| ["set", "eth-main", value, "--temporary", "--no-guard"];
    rig.good(&set("ipv6.method=link-local")).await;
    let method = |settings: &Settings| settings.get("ipv6.method").unwrap().unwrap();
    assert_eq!(method(&rig.fake.applied("aaeth1")), "link-local");
    let stored = rig.fake.settings("Wired connection 1").unwrap();
    assert_eq!(method(&stored), "auto");
    let shown = rig.good(&set("ipv6.method=link-local")).await;
    assert_eq!(shown, "aaeth1 has these settings already.\n");
    assert_eq!(rig.fake.calls(), ["reapply aaeth1"]);
}

#[tokio::test]
async fn networks_are_joined() {
    let rig = Rig::new().await;
    let shown = rig.good(&["wifi", "use", "wifi"]).await;
    assert_eq!(shown, "wifi is in use already.\n");
    let shown = rig
        .good(&["wifi", "use", "backup-wifi", "--no-guard"])
        .await;
    assert!(!shown.contains("the other password"), "{shown}");
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("backup-wifi"));
    rig.good(&["wifi", "use", "wifi", "--no-guard"]).await;
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("home"));
    // It is not in use if it does not come up.
    rig.fake.state().device("wlan0").polls_left = u32::MAX;
    let shown = rig.good(&["wifi", "use", "wifi", "--no-guard"]).await;
    assert!(shown.contains("Done"), "{shown}");
}

#[tokio::test]
async fn networks_are_not_joined_again_with_another_profile() {
    let rig = Rig::new().await;
    for (id, used) in [("a twin", 1), ("another twin", 2)] {
        let mut twin = rig.fake.settings("home").unwrap();
        twin.set("connection.id", id).unwrap();
        let uuid = Settings::ethernet(id, "").unwrap();
        for (key, value) in [
            ("uuid", uuid.raw("connection", "uuid").unwrap().clone()),
            ("timestamp", host_network::value::Value::U64(used)),
        ] {
            twin.set_raw("connection", key, value);
        }
        rig.fake.store(twin);
    }
    let shown = rig.good(&["wifi", "use", "wifi"]).await;
    assert_eq!(shown, "wifi is in use already.\n");
    // Otherwise, the one that worked last is more likely to have the right password.
    rig.fake.state().device("wlan0").active = None;
    rig.good(&["wifi", "use", "wifi", "--no-guard"]).await;
    assert_eq!(rig.fake.calls(), ["activate another twin on wlan0"]);
}

#[tokio::test]
async fn networks_are_joined_with_the_adapter_that_is_in_use() {
    let rig = Rig::new().await;
    {
        let mut state = rig.fake.state();
        state.add_device("wlan1", 2);
        state.device("wlan0").active = None;
    }
    let mut other = Settings::wifi("other", "other network", "the other password").unwrap();
    other.set("connection.interface-name", "wlan1").unwrap();
    rig.fake.store(other);
    rig.fake.activate("other", "wlan1");
    rig.good(&["wifi", "use", "wifi", "--no-guard"]).await;
    // The password gets to disk too.
    let calls = rig.fake.calls();
    assert_eq!(calls, ["add wifi", "activate wifi on wlan1"]);
    let mut state = rig.fake.state();
    let profile = state.named("wifi");
    assert!(!profile.in_memory && profile.settings.has_secrets());
    assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
}

#[tokio::test]
async fn a_network_that_is_joined_at_the_second_attempt_is_stored() {
    let rig = Rig::new().await;
    let join = ["wifi", "use", "backup-wifi", "--no-guard"];
    // The access point is out of reach.
    rig.fake.state().unusable.push("backup-wifi".to_owned());
    rig.bad(&join).await;
    rig.fake.state().unusable.clear();
    let shown = rig.good(&join).await;
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("backup-wifi"));
    let mut state = rig.fake.state();
    // Otherwise, it is gone after a restart.
    let profile = state.named("backup-wifi");
    assert!(!profile.in_memory, "{shown}");
    assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
}

#[tokio::test]
async fn networks_that_only_are_in_memory_are_stored() {
    // For example after a guard that was killed.
    for in_use in [true, false] {
        let rig = Rig::new().await;
        {
            let mut state = rig.fake.state();
            let home = state.named("home");
            (home.in_memory, home.disk) = (true, None);
            if !in_use {
                state.device("wlan0").active = None;
            }
        }
        let shown = rig.good(&["wifi", "use", "wifi", "--no-guard"]).await;
        let wanted = match in_use {
            true => "store the profile of the network wifi on disk",
            false => "use the network wifi on wlan0, and store its profile on disk",
        };
        assert!(shown.contains(wanted), "{shown}");
        assert_eq!(rig.fake.active("wlan0").as_deref(), Some("home"));
        {
            let mut state = rig.fake.state();
            let home = state.named("home");
            assert!(!home.in_memory && home.settings.has_secrets());
            assert_eq!(home.disk.as_ref(), Some(&home.settings));
        }
        let shown = rig.good(&["wifi", "use", "wifi", "--no-guard"]).await;
        assert_eq!(shown, "wifi is in use already.\n");
    }
}

#[tokio::test]
async fn storing_a_network_that_is_in_use_does_not_interrupt_it() {
    for guarded in [false, true] {
        let rig = Rig::new().await;
        {
            // Somebody changed the profile in memory, but not the adapter yet.
            let mut state = rig.fake.state();
            let home = state.named("home");
            (home.in_memory, home.disk) = (true, None);
            let mac = "02:00:00:00:00:98";
            home.settings.set("wifi.cloned-mac-address", mac).unwrap();
        }
        let applied = rig.fake.applied("wlan0");
        let wifi = ["wifi", "use", "wifi"];
        let shown = match guarded {
            true => rig.good(&rig.guarded(&wifi)).await,
            false => rig.good(&[&wifi[..], &["--no-guard"]].concat()).await,
        };
        let wanted = "Done. The adapter that uses it was left alone.";
        assert!(shown.contains(wanted), "{shown}");
        let calls = rig.fake.calls();
        assert!(calls.iter().all(|call| call == "update home"), "{calls:?}");
        assert_eq!(rig.fake.applied("wlan0"), applied);
        let mut state = rig.fake.state();
        let home = state.named("home");
        assert_eq!(home.disk.as_ref(), Some(&home.settings));
    }
}

/// Adds a profile with a guard. The answer to the last step is lost, so the profile stays on disk.
async fn leave_on_disk(rig: &Rig, settings: Settings, interface: &str) {
    let change = host_network::Change::Add {
        settings,
        storage: host_network::manager::Storage::Disk,
        activate_on: Some(interface.to_owned()),
    };
    let manager = rig.fake.impatient_manager(Duration::from_secs(2)).await;
    let address = rig.listener.local_addr().unwrap();
    let check = connection_check::ConnectionCheck::device("test", address, None);
    let guard = host_network::Guard {
        hold: Duration::ZERO,
        settle: Duration::ZERO,
        retry: Duration::ZERO,
        ..host_network::Guard::new(vec![check])
    };
    rig.fake.state().silent.insert("Update2", 0);
    let nothing_missing = async || Ok(Vec::new());
    let never = std::future::pending();
    let result = manager.change_guarded(&change, &guard, nothing_missing, never, |_| {});
    let host_network::Guarded::Undone { outcome, .. } = result.await.unwrap() else {
        panic!("it was kept");
    };
    let problem = outcome.unwrap_err();
    assert!(
        problem.contains("on disk now with connection.autoconnect=no"),
        "{problem}"
    );
}

#[tokio::test]
async fn a_network_that_stayed_on_disk_is_used_after_a_restart_once_it_is_joined() {
    let rig = Rig::new().await;
    let settings = Settings::wifi("backup-wifi", "other network", "the other password");
    leave_on_disk(&rig, settings.unwrap(), "wlan0").await;
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("home"));
    // The second attempt goes well.
    let join = ["wifi", "use", "backup-wifi", "--no-guard"];
    let shown = rig.good(&join).await;
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("backup-wifi"));
    let wanted = "Going to use the network backup-wifi on wlan0, and let NetworkManager use its profile by itself\n  \
                  connection.autoconnect: no -> (not set)\n";
    assert!(shown.starts_with(wanted), "{shown}");
    let on_disk = || {
        let mut state = rig.fake.state();
        let profile = state.named("backup-wifi");
        let disk = profile.disk.clone().unwrap();
        (disk.autoconnect(), disk.has_secrets())
    };
    assert_eq!(on_disk(), (true, true));

    // Also if somebody used it in the meantime. It is not interrupted then.
    {
        let mut state = rig.fake.state();
        let profile = state.named("backup-wifi");
        profile
            .settings
            .set("connection.autoconnect", "no")
            .unwrap();
        profile.disk = Some(profile.settings.clone());
    }
    let before = rig.fake.calls().len();
    let shown = rig.good(&join).await;
    let wanted = "backup-wifi is in use already.\nGoing to let NetworkManager use the profile of the network \
                  backup-wifi by itself\n";
    assert!(shown.starts_with(wanted), "{shown}");
    assert_eq!(on_disk(), (true, true));
    assert_eq!(rig.fake.calls()[before..], ["update backup-wifi"]);
    let shown = rig.good(&join).await;
    assert_eq!(shown, "backup-wifi is in use already.\n");
}

#[tokio::test]
async fn a_network_that_others_joined_is_left_to_them() {
    let rig = Rig::new().await;
    rig.fake.state().device("wlan0").active = None;
    let mut made = Settings::wifi("made by others", "other network", "").unwrap();
    made.set("connection.autoconnect", "no").unwrap();
    rig.fake.add_external("wlan0", 2, made);
    let shown = rig.good(&["wifi", "use", "backup-wifi"]).await;
    assert_eq!(shown, "backup-wifi is in use already.\n");
}

#[tokio::test]
async fn networks_with_spaces_are_joined_once() {
    let rig = Rig::new().await;
    let layout = LAYOUT.replace("other network", " other network ");
    std::fs::write(rig.file("network.json"), layout).unwrap();
    for _ in 0..2 {
        rig.good(&["wifi", "use", "backup-wifi", "--no-guard"])
            .await;
    }
    let calls = ["add backup-wifi", "activate backup-wifi on wlan0"];
    assert_eq!(rig.fake.calls(), calls);
}

#[tokio::test]
async fn what_cannot_survive_is_not_watched() {
    let rig = Rig::new().await;
    // A router that answers, for the network that this computer leaves.
    let address = rig.listener.local_addr().unwrap();
    let layout = LAYOUT.replace(
        "\"wifi\":",
        "\"router\": { \"ip\": \"127.0.0.1\" }, \"wifi\":",
    );
    std::fs::write(rig.file("network.json"), layout).unwrap();
    let ignored = ["--ignore", "IPv4", "--ignore", "dns", "--ignore", "switch"];
    let arguments = [&["wifi", "use", "backup-wifi"][..], &ignored].concat();
    let error = rig.bad(&arguments).await;
    assert!(error.contains("there is nothing to watch"), "{error}");
    for name in ["router", "IPv6"] {
        let wanted = format!("{name} cannot survive this, so it is not watched");
        assert!(error.contains(&wanted), "{error}");
    }
    // The same for a profile that becomes one for another network, but not for other changes of it.
    let arguments = [&["set", "home", "wifi.ssid=x"][..], &ignored].concat();
    let error = rig.bad(&arguments).await;
    assert!(error.contains("there is nothing to watch"), "{error}");
    let others = [
        "--ignore", "IPv6", "--hold", "0", "--settle", "0", "--retry", "0",
    ];
    let arguments = [&["set", "home", "wifi.mtu=1400"][..], &ignored, &others].concat();
    let output = rig.run(&arguments).await;
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(!error.contains("cannot survive"), "{error}");
    let (good, json) = rig
        .json(&rig.guarded(&["wifi", "use", "backup-wifi"]))
        .await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["undone"], "{json}");
    assert_eq!(
        json["steps"][0]["report"]["watched"][0],
        address.to_string()
    );
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("home"));
    assert_eq!(rig.fake.settings("backup-wifi"), None);
}

#[tokio::test]
async fn what_is_reached_with_an_old_address_is_not_watched() {
    let rig = Rig::new().await;
    rig.good(&["apply", "eth-main", "--no-guard"]).await;
    let before = rig.fake.calls();
    let ignored = ["--ignore", "IPv4", "--ignore", "IPv6", "--ignore", "DNS"];
    let set = ["set", "aaeth1", "ipv4.method=disabled", "ipv4.addresses="];
    let last = ["profiles", "restore", "--last"];
    for (arguments, readable) in [(&set[..], true), (&last, true), (&last, false)] {
        if !readable {
            // Then the profile says what the adapter should have.
            rig.fake.state().denied.push("GetAppliedConnection");
        }
        let error = rig.bad(&[arguments, &ignored].concat()).await;
        assert!(
            error.contains("switch cannot survive this, so it is not watched"),
            "{error}"
        );
        assert!(error.contains("there is nothing to watch"), "{error}");
    }
    assert_eq!(rig.fake.calls(), before);
}

#[tokio::test]
async fn what_needs_a_temporary_address_is_not_watched() {
    let rig = Rig::new().await;
    let set = ["set", "aaeth1", "ipv4.method=manual", "--temporary"];
    let address = ["ipv4.addresses=192.0.2.2/24", "--no-guard"];
    rig.good(&[&set[..], &address].concat()).await;
    let before = rig.fake.calls();
    let ignored = ["--ignore", "IPv4", "--ignore", "IPv6", "--ignore", "DNS"];
    let restore = ["profiles", "restore", "--last"];
    let other = [&set[..], &["ipv4.addresses=198.51.100.2/24"]].concat();
    for arguments in [&restore[..], &other] {
        let error = rig.bad(&[arguments, &ignored].concat()).await;
        assert!(
            error.contains("switch cannot survive this, so it is not watched"),
            "{error}"
        );
        assert!(error.contains("there is nothing to watch"), "{error}");
    }
    assert_eq!(rig.fake.calls(), before);
    // Unless it is in the same network.
    let same = [&set[..], &["ipv4.addresses=192.0.2.3/24"]].concat();
    let error = rig.bad(&[&same[..], &ignored].concat()).await;
    assert!(!error.contains("cannot survive"), "{error}");
}

#[tokio::test]
async fn what_the_present_network_has_is_not_watched() {
    // Somebody changed the profile, but WiFi is still in the old network.
    let rig = Rig::new().await;
    let use_it = ["use", "home", "--ignore", "IPv4", "--ignore", "DNS"];
    let use_it = [&use_it[..], &["--ignore", "switch"]].concat();
    let mut home = rig.fake.settings("home").unwrap();
    home.set("wifi.ssid", "new network").unwrap();
    rig.fake.state().named("home").settings = home;
    let error = rig.bad(&use_it).await;
    let wanted = "IPv6 cannot survive this, so it is not watched";
    assert!(error.contains(wanted), "{error}");
}

#[tokio::test]
async fn good_changes_are_kept() {
    let rig = Rig::with_loopback().await;
    let arguments = rig.guarded(&["set", "lo", "ethernet.mtu=1400"]);
    let shown = rig.good(&arguments).await;
    assert!(shown.contains("ethernet.mtu: (not set) -> 1400"), "{shown}");
    assert!(shown.contains("Done, without taking"), "{shown}");
    assert!(
        shown.contains("The connection survived it (127."),
        "{shown}"
    );
    assert_eq!(rig.stored().len(), 1);
    let shown = rig.good(&arguments).await;
    assert_eq!(shown, "\"loop\" has these settings already.\n");

    let temporary = ["set", "lo", "ipv6.method=disabled", "--temporary"];
    let (good, json) = rig.json(&rig.guarded(&temporary)).await;
    assert!(good, "{json}");
    assert_eq!(outcomes(&json), ["kept"]);
    let step = &json["steps"][0];
    assert_eq!(step["applied"], "reapplied");
    assert_eq!(step["diffs"][0]["name"], "ipv6.method");
    // What the profile says is not there any more, so `use` has something to do.
    let (good, json) = rig.json(&rig.guarded(&["use", "loop"])).await;
    assert!(good, "{json}");
    let method = rig.fake.applied("lo").get("ipv6.method").unwrap();
    assert_eq!(method.as_deref(), Some("link-local"));
}

#[tokio::test]
async fn changes_without_an_effect_on_this_computer_are_undone() {
    let rig = Rig::with_loopback().await;
    let before = rig.fake.settings("loop");
    let set = ["set", "lo", "ipv4.addresses=192.0.2.9/24"];
    for temporary in [false, true] {
        let more = if temporary { &["--temporary"][..] } else { &[] };
        let arguments = rig.guarded(&[&set, more].concat());
        let shown = rig.bad(&arguments).await;
        assert!(
            shown.contains("Undone: lo does not have the address 192.0.2.9/24"),
            "{shown}"
        );
        assert!(shown.contains("Everything is as it was."), "{shown}");
        assert_eq!(rig.fake.settings("loop"), before);
        assert_eq!(rig.fake.applied("lo").addresses(), [cidr("127.0.0.1/8")]);
        let (good, json) = rig.json(&arguments).await;
        assert!(!good);
        assert_eq!(outcomes(&json), ["undone"]);
        assert_eq!(json["steps"][0]["complete"], true);
    }
    assert_eq!(rig.stored(), [""; 0].map(PathBuf::from));
}

#[tokio::test]
async fn profiles_that_are_not_in_use_have_no_effect_to_wait_for() {
    let rig = Rig::with_loopback().await;
    let mut spare = loopback();
    spare.set("connection.id", "spare").unwrap();
    spare.set("ipv4.addresses", "192.0.2.5/24").unwrap();
    rig.fake.store(spare);
    let set = ["set", "spare", "connection.autoconnect-priority=5"];
    let shown = rig.good(&rig.guarded(&set)).await;
    assert!(shown.contains("Done. No adapter uses it."), "{shown}");
    // But profiles that are not for one adapter have, if one uses them.
    let mut free = loopback();
    free.set("connection.id", "free").unwrap();
    free.set("connection.interface-name", "").unwrap();
    rig.fake.store(free);
    rig.fake.activate("free", "aaeth2");
    let set = ["set", "free", "connection.autoconnect-priority=5"];
    let shown = rig.bad(&rig.guarded(&set)).await;
    assert!(shown.contains("there is no adapter aaeth2"), "{shown}");
}

#[tokio::test]
async fn adapters_are_taken_down() {
    let rig = Rig::new().await;
    let arguments = rig.guarded(&["disconnect", "eth-main"]);
    let shown = rig.good(&arguments).await;
    assert!(shown.contains("Done. The adapter is down."), "{shown}");
    assert_eq!(rig.fake.active("aaeth1"), None);
    let shown = rig.good(&arguments).await;
    assert_eq!(shown, "aaeth1 is down already.\n");
}

#[tokio::test]
async fn set_stores_profiles_that_networkmanager_made() {
    let rig = Rig::new().await;
    rig.fake.make_generated("Wired connection 1");
    rig.good(&["set", "aaeth1", "ipv6.method=disabled", "--no-guard"])
        .await;
    assert!(rig.fake.state().named("Wired connection 1").disk.is_some());
}

#[tokio::test]
async fn roles_win_over_names_of_profiles() {
    let rig = Rig::new().await;
    let mut stale = support::automatic("eth-main", "eth9");
    stale.set("connection.autoconnect", "no").unwrap();
    rig.fake.store(stale);
    let set = ["set", "eth-main", "ethernet.mtu=1400", "--no-guard"];
    rig.good(&set).await;
    assert_eq!(
        rig.fake.calls(),
        ["update Wired connection 1", "reapply aaeth1"]
    );
    let shown = rig.good(&["profiles", "show", "eth-main"]).await;
    assert!(
        shown.contains("connection.id = Wired connection 1"),
        "{shown}"
    );
}

#[tokio::test]
async fn names_that_are_roles_of_something_else_are_refused() {
    let rig = Rig::new().await;
    // The adapters were swapped in the file after this profile was made.
    let mut swapped = support::automatic("eth-main", "aaeth2");
    swapped.set("connection.autoconnect", "no").unwrap();
    let uuid = swapped.uuid().unwrap().to_owned();
    rig.fake.store(swapped);
    for arguments in [
        &["use", "eth-main", "--no-guard"][..],
        &["profiles", "delete", "eth-main", "--yes"],
    ] {
        let error = rig.bad(arguments).await;
        assert!(
            error.contains("is for aaeth2, but eth-main is the role of aaeth1"),
            "{error}"
        );
        assert!(error.contains(&uuid), "{error}");
    }
    // Or there is another one for the same adapter.
    let stale = support::automatic("eth-spare", "aaeth2");
    rig.fake.store(stale);
    rig.fake.activate("eth-main", "aaeth2");
    let delete = ["profiles", "delete", "eth-spare", "--yes"];
    let error = rig.bad(&delete).await;
    let wanted = "eth-spare is the role of aaeth2, which uses \"eth-main\"";
    assert!(error.contains(wanted), "{error}");
    assert_eq!(rig.fake.calls(), [""; 0]);
    // It can be used, and it is clear what is meant then.
    rig.good(&["use", "eth-spare", "--no-guard"]).await;
    rig.good(&delete).await;
    rig.good(&["profiles", "delete", &uuid, "--yes"]).await;
}

#[tokio::test]
async fn set_stores_what_only_is_in_memory() {
    let rig = Rig::with_loopback().await;
    rig.fake.make_generated("loop");
    // This is undone. Nothing says that NetworkManager made the profile after that.
    let wrong = rig.guarded(&["set", "lo", "ipv4.addresses=192.0.2.9/24"]);
    rig.bad(&wrong).await;
    let is_stored = || {
        let mut state = rig.fake.state();
        let profile = state.named("loop");
        assert!(!profile.generated);
        (profile.in_memory, profile.disk.is_some())
    };
    assert_eq!(is_stored(), (true, false));
    let set = rig.guarded(&["set", "lo", "ipv6.method=disabled"]);
    let shown = rig.good(&set).await;
    assert!(shown.contains("and store it on disk"), "{shown}");
    assert_eq!(is_stored(), (false, true));
}

#[tokio::test]
async fn settings_that_could_not_be_used_at_once_are_stored() {
    let rig = Rig::new().await;
    let id = "Wired connection 1";
    rig.fake.make_generated(id);
    // It needs the adapter to go down, and there is no DHCP server.
    rig.fake.state().unusable.push(id.to_owned());
    let mac = "ethernet.cloned-mac-address=02:00:00:00:00:99";
    let set = ["set", id, mac, "--no-guard"];
    let shown = rig.bad(&set).await;
    assert!(shown.contains("and store it on disk"), "{shown}");
    assert!(rig.fake.state().named(id).disk.is_some(), "{shown}");
    let shown = rig.good(&set).await;
    assert!(shown.contains("has these settings already"), "{shown}");
    let mut state = rig.fake.state();
    let profile = state.named(id);
    assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
}

#[tokio::test]
async fn set_stores_profiles_that_have_the_settings_already() {
    for generated in [true, false] {
        let rig = Rig::with_loopback().await;
        rig.fake.make_generated("loop");
        rig.fake.state().named("loop").generated = generated;
        for guarded in [true, false] {
            let set = ["set", "lo", "ipv6.method=link-local"];
            let set = match guarded {
                true => rig.guarded(&set),
                false => [&set[..], &["--no-guard"]].concat(),
            };
            let (good, json) = rig.json(&set).await;
            assert!(good, "{json}");
            assert!(text(&json["notes"][0]).contains("has these settings already"));
            let what = text(&json["steps"][0]["what"]);
            assert!(what.starts_with("store \"loop\" on disk"), "{what}");
            {
                let mut state = rig.fake.state();
                let profile = state.named("loop");
                assert!(!profile.in_memory && !profile.generated);
                assert_eq!(profile.disk.as_ref(), Some(&profile.settings));
            }
            // The next time, there is nothing to do.
            let shown = rig.good(&set).await;
            assert_eq!(shown, "\"loop\" has these settings already.\n");
            rig.fake.make_generated("loop");
        }
    }
    // What only describes what others did is left to them.
    let rig = Rig::new().await;
    let made = support::automatic("made by others", "aaeth2");
    rig.fake.add_external("aaeth2", 1, made);
    let set = ["set", "made by others", "ipv6.method=auto", "--no-guard"];
    rig.good(&set).await;
    assert_eq!(rig.fake.calls(), [""; 0]);
}

#[tokio::test]
async fn storing_a_profile_does_not_end_temporary_settings() {
    let rig = Rig::new().await;
    rig.fake.make_generated("Wired connection 1");
    let set = ["set", "aaeth1", "ipv6.method=disabled", "--temporary"];
    rig.good(&[&set[..], &["--no-guard"]].concat()).await;
    // The profile has this already.
    let set = ["set", "aaeth1", "ipv6.method=auto", "--no-guard"];
    let shown = rig.good(&set).await;
    assert!(shown.contains("was left alone"), "{shown}");
    let now = rig.fake.applied("aaeth1").get("ipv6.method").unwrap();
    assert_eq!(now.as_deref(), Some("disabled"), "{shown}");
    let mut state = rig.fake.state();
    assert!(state.named("Wired connection 1").disk.is_some());
}

#[tokio::test]
async fn where_profiles_are_stored_is_shown_and_put_back() {
    for generated in [true, false] {
        let rig = Rig::new().await;
        rig.good(&["apply", "eth-main", "--no-guard"]).await;
        let id = "Wired connection 1";
        rig.fake.make_generated(id);
        rig.fake.state().named(id).generated = generated;
        let shown = rig.good(&["apply", "eth-main", "--no-guard"]).await;
        assert!(shown.contains("and store its profile on disk"), "{shown}");
        let files = rig.stored();
        let file = files.last().unwrap().to_str().unwrap();
        let diff = rig.good(&["profiles", "diff", file]).await;
        assert_eq!(
            diff,
            "Wired connection 1: is on disk, and was only in memory\n"
        );
        let restore = ["profiles", "restore", "--last", "--no-guard"];
        let shown = rig.bad(&restore).await;
        assert!(
            shown.contains("was only in memory, and is on disk now"),
            "{shown}"
        );
        assert!(!shown.contains("as they were"), "{shown}");
        let mut state = rig.fake.state();
        assert!(state.named(id).disk.is_some());
        assert_eq!(state.netplan_rewrites, 0);
    }
}

#[tokio::test]
async fn adapters_can_be_used_after_a_restore() {
    let rig = Rig::new().await;
    rig.good(&["apply", "eth-spare", "--no-guard"]).await;
    rig.good(&["profiles", "restore", "--last", "--no-guard"])
        .await;
    assert_eq!(rig.fake.active("aaeth2"), None);
    assert!(rig.fake.state().device("aaeth2").autoconnect);
}

/// Removes what older files do not say.
fn make_older(file: &str, names: &[&str]) {
    let json = std::fs::read_to_string(file).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&json).unwrap();
    for name in names {
        assert!(json.as_object_mut().unwrap().remove(*name).is_some());
    }
    std::fs::write(file, json.to_string()).unwrap();
}

#[tokio::test]
async fn a_restore_does_not_hide_that_an_adapter_uses_a_profile() {
    let unknown = "Not restored: aaeth2 uses \"eth-spare\", which it did not use then.";
    let lost =
        "Not restored: aaeth2 was not configured by NetworkManager, which cannot be put back.";
    for (case, wanted) in [
        ("others, new", lost),
        ("others, stored", lost),
        ("others, down", lost),
        ("no link", unknown),
        ("older file", unknown),
    ] {
        let rig = Rig::new().await;
        let older = rig.file("older.json");
        if case.starts_with("others") {
            let made = support::automatic("made by others", "aaeth2");
            rig.fake.add_external("aaeth2", 1, made);
        }
        match case {
            "others, stored" => {
                rig.fake.store(support::automatic("spare", "aaeth2"));
                rig.good(&["use", "spare", "--no-guard"]).await;
            }
            "others, down" => {
                rig.good(&["disconnect", "aaeth2", "--no-guard"]).await;
            }
            "no link" => {
                rig.fake.state().device("aaeth2").carrier = false;
                rig.bad(&["apply", "eth-spare", "--no-guard"]).await;
                // The cable is plugged in.
                let mut state = rig.fake.state();
                state.device("aaeth2").carrier = true;
                state.use_by_itself();
            }
            "older file" => {
                rig.good(&["profiles", "save", &older]).await;
                make_older(&older, &["down", "usable", "others", "secrets_of"]);
                rig.good(&["apply", "eth-spare", "--no-guard"]).await;
            }
            _ => {
                rig.good(&["apply", "eth-spare", "--no-guard"]).await;
            }
        }
        let files = rig.stored();
        let file = match case {
            "older file" => &older,
            _ => files.last().unwrap().to_str().unwrap(),
        };
        let diff = rig.good(&["profiles", "diff", file]).await;
        assert!(diff.contains("aaeth2: "), "{case}: {diff}");
        let before = rig.fake.calls();
        for (more, prefix) in [
            ("--dry-run", "Cannot be restored"),
            ("--no-guard", "Not restored"),
        ] {
            let shown = rig.bad(&["profiles", "restore", file, more]).await;
            let wanted = wanted.replace("Not restored", prefix);
            assert!(shown.contains(&wanted), "{case}: {shown}");
            for wrong in ["as it was", "as they were", "nothing to change"] {
                assert!(!shown.contains(wrong), "{case}: {shown}");
            }
        }
        // It is not known what to do about it.
        assert_eq!(rig.fake.calls(), before, "{case}");
    }
}

#[tokio::test]
async fn a_restore_looks_once_more_at_the_end() {
    let rig = Rig::new().await;
    rig.fake.store(support::automatic("spare", "aaeth2"));
    let file = rig.file("before.json");
    rig.good(&["profiles", "save", &file]).await;
    // Somebody uses a profile after it was found that there is nothing to do: for the next step, and at all.
    let (sender, receiver) = oneshot::channel();
    let (mut sender, mut lists) = (Some(sender), 0);
    {
        let mut state = rig.fake.state();
        let method = "ListConnections";
        state.slow.insert(method, Duration::from_millis(200));
        state.hook = Some(Box::new(move |called| {
            lists += usize::from(called == method);
            if lists == 3
                && let Some(sender) = sender.take()
            {
                sender.send(()).unwrap();
            }
        }));
    }
    let others = async {
        receiver.await.unwrap();
        rig.fake.activate("spare", "aaeth2");
    };
    let restore = ["profiles", "restore", &file, "--no-guard"];
    let (shown, ()) = tokio::join!(rig.bad(&restore), others);
    let wanted = "Not restored: aaeth2: uses spare instead of nothing.";
    assert!(shown.contains(wanted), "{shown}");
    assert!(!shown.contains("as they were"), "{shown}");
}

#[tokio::test]
async fn a_restore_does_not_say_that_a_password_is_as_it_was() {
    let problem = "the password of \"home\" can be the changed one, as passwords are not stored.";
    for kind in ["in use", "unused", "with more"] {
        let rig = Rig::new().await;
        let mut set = vec!["set", "home", "wifi-security.psk=another password"];
        match kind {
            "in use" => {}
            // Nothing shows that the password is wrong.
            "unused" => rig.fake.state().device("wlan0").active = None,
            _ => set.push("wifi.mtu=1400"),
        }
        let set = match kind {
            "unused" => rig.guarded(&set),
            _ => [&set[..], &["--no-guard"]].concat(),
        };
        rig.good(&set).await;
        let files = rig.stored();
        let stored = std::fs::read_to_string(&files[0]).unwrap();
        assert!(!stored.contains("password"), "{stored}");
        let restore = ["profiles", "restore", "--last"];
        for (more, prefix) in [
            ("--dry-run", "Cannot be restored: "),
            ("--no-guard", "Not restored: "),
        ] {
            let shown = rig.bad(&[&restore[..], &[more]].concat()).await;
            assert!(shown.contains(&format!("{prefix}{problem}")), "{shown}");
            for wrong in ["as it was", "as they were", "nothing to change"] {
                assert!(!shown.contains(wrong), "{shown}");
            }
        }
        let password = rig.fake.password("home");
        assert_eq!(password.as_deref(), Some("another password"));
        // Everything else is taken back.
        let home = rig.fake.settings("home").unwrap();
        assert_eq!(home.get("wifi.mtu").unwrap(), None);
    }
}

#[tokio::test]
async fn a_restore_says_whether_passwords_were_compared() {
    let rig = Rig::new().await;
    let restore = ["profiles", "restore", "--last", "--no-guard"];
    let compared = "Passwords were not compared.";
    let set = ["set", "aaeth1", "ethernet.mtu=1400", "--no-guard"];
    rig.good(&set).await;
    let files = rig.stored();
    let file = files[0].to_str().unwrap();
    let shown = rig.good(&restore).await;
    assert!(shown.contains("The profiles are as they were."), "{shown}");
    assert!(!shown.contains(compared), "{shown}");
    // Later commands can have changed some.
    let with_file = ["profiles", "restore", file, "--no-guard"];
    let dry = ["profiles", "restore", file, "--dry-run"];
    let wanted = [
        format!("The profiles are as they were. {compared}"),
        format!("There is nothing to change. {compared}"),
    ];
    for (arguments, wanted) in [&with_file, &dry].into_iter().zip(&wanted) {
        let shown = rig.good(arguments).await;
        assert!(shown.contains(wanted), "{shown}");
    }
    // Older files do not say it.
    make_older(file, &["secrets_of"]);
    let shown = rig.good(&restore).await;
    assert!(shown.contains(&wanted[0]), "{shown}");
    rig.good(&["apply", "eth-spare", "--no-guard"]).await;
    rig.good(&["disconnect", "aaeth2", "--no-guard"]).await;
    rig.fake.state().device("aaeth2").autoconnect = true;
    let shown = rig.good(&with_file).await;
    let wanted = format!("\"eth-spare\". Everything else is as it was. {compared}");
    assert!(shown.contains(&wanted), "{shown}");
}

#[tokio::test]
async fn adapters_that_must_not_be_used_by_themselves_stay_so_after_a_restore() {
    let rig = Rig::new().await;
    // A profile that any adapter can use.
    rig.fake.store(support::automatic("free", ""));
    rig.fake.activate("free", "aaeth2");
    rig.good(&["disconnect", "aaeth2", "--no-guard"]).await;
    rig.fake.activate("free", "aaeth1");
    assert!(!rig.fake.state().device("aaeth2").autoconnect);
    let used = ["use", "free", "-i", "aaeth2", "--no-guard"];
    rig.good(&used).await;
    let files = rig.stored();
    let file = files.last().unwrap().to_str().unwrap();
    let restore = ["profiles", "restore", "--last", "--no-guard"];
    let shown = rig.good(&restore).await;
    let diff = rig.good(&["profiles", "diff", file]).await;
    assert_eq!(rig.fake.active("aaeth1").as_deref(), Some("free"));
    assert!(shown.contains("The profiles are as they were."), "{shown}");
    assert_eq!(diff, "No differences.\n", "{shown}");
    assert!(!rig.fake.state().device("aaeth2").autoconnect);
}

#[tokio::test]
async fn what_could_not_be_undone_ends_a_command() {
    // Something else configured the first adapter, which cannot be put back.
    let rig = Rig::new().await;
    let made = support::automatic("made by others", "aaeth1");
    rig.fake.add_external("aaeth1", 1, made);
    let (good, json) = rig.json(&rig.guarded(&["apply"])).await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["undone"], "{json}");
    let step = &json["steps"][0];
    assert_eq!(step["complete"], false);
    let problem = text(&step["problem"]);
    assert!(
        problem.contains("not configured by NetworkManager"),
        "{problem}"
    );
    assert_eq!(rig.fake.settings("eth-spare"), None);
    // So there is something to go back to.
    assert_eq!(rig.stored().len(), 1);

    let rig = Rig::new().await;
    let file = rig.file("before.json");
    rig.good(&["profiles", "save", &file]).await;
    for name in ["aaeth1", "wlan0"] {
        rig.good(&["disconnect", name, "--no-guard"]).await;
    }
    let made = support::automatic("made by others", "aaeth1");
    rig.fake.add_external("aaeth1", 1, made);
    let restore = rig.guarded(&["profiles", "restore", &file]);
    let (good, json) = rig.json(&restore).await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["undone"], "{json}");
    assert_eq!(json["steps"][0]["complete"], false);
    assert_eq!(rig.fake.active("wlan0"), None);
}

#[tokio::test]
async fn what_cannot_be_compared_is_said() {
    let rig = Rig::new().await;
    rig.fake.store(support::automatic("spare", "aaeth2"));
    let note = "NetworkManager does not use the profile \"spare\" by itself until it is used on purpose, a cable is \
                plugged in for it, or NetworkManager restarts";
    let arguments = rig.guarded(&["use", "spare"]);
    let shown = rig.bad(&arguments).await;
    let wanted = format!(
        "Everything that can be compared is as it was.\nThis can be different from before: {note}.\n"
    );
    assert!(shown.ends_with(&wanted), "{shown}");
    let (_, json) = rig.json(&arguments).await;
    let step = &json["steps"][0];
    assert_eq!(step["complete"], true, "{json}");
    assert_eq!(step["notes"], serde_json::json!([note]));
    // There is nothing that a restore could take back.
    assert_eq!(rig.stored(), [""; 0].map(PathBuf::from));
    // It does not keep the next step from being made.
    rig.fake.make_generated("spare");
    rig.fake.state().device("aaeth1").active = None;
    let (_, json) = rig.json(&rig.guarded(&["apply"])).await;
    assert_eq!(outcomes(&json), ["undone", "undone"], "{json}");
    let notes = json["steps"][0]["notes"].as_array().unwrap();
    assert!(text(&notes[0]).contains("\"Wired connection 1\""), "{json}");
}

#[tokio::test]
async fn every_command_prints_one_document() {
    let rig = Rig::new().await;
    for (arguments, good, count) in [
        (&["apply", "--dry-run"][..], true, 2),
        (&["apply", "--no-guard"], true, 2),
        (&["apply", "--no-guard"], true, 0),
        (&["set", "aaeth1", "ipv4.method=manual"], true, 0),
        (
            &["set", "aaeth1", "ipv4.method=manual", "--temporary"],
            true,
            0,
        ),
        (&["set", "aaeth1", "ipv4.method=static"], false, 0),
        (&["set", "nothing", "ipv4.method=auto"], false, 0),
        (&["wifi", "use", "wifi"], true, 0),
        (&["profiles", "restore", "--last", "--dry-run"], true, 2),
        (&["profiles", "restore", "--last", "--no-guard"], true, 2),
        (&["profiles", "restore", "--last", "--dry-run"], true, 0),
        (&["disconnect", "aaeth2"], true, 0),
        (&["disconnect", "aaeth1", "--no-guard"], true, 1),
        (&["use", "Wired connection 1", "--no-guard"], true, 1),
    ] {
        let (success, json) = rig.json(arguments).await;
        assert_eq!(success, good, "{arguments:?}: {json}");
        let steps = json["steps"].as_array().unwrap();
        assert_eq!(steps.len(), count, "{arguments:?}: {json}");
        let problems = json["problems"].as_array().unwrap();
        assert_eq!(problems.is_empty(), good, "{arguments:?}: {json}");
        let silent = steps.is_empty() && json["notes"].as_array().unwrap().is_empty();
        assert!(!silent || !problems.is_empty(), "{arguments:?}: {json}");
    }
}

// More than one command, and signals

#[tokio::test]
async fn only_one_change_is_watched_at_a_time() {
    let rig = Rig::with_loopback().await;
    let address = rig.listener.local_addr().unwrap().to_string();
    let set = ["set", "lo", "ipv6.method=disabled", "--hold", "600"];
    let set = [&set[..], &["--retry", "0", "--check", &address]].concat();
    let (mut child, _lines) = rig.start(&set, "watching").await;
    let error = rig.bad(&rig.guarded(&["disconnect", "aaeth1"])).await;
    assert!(error.contains("another change is being watched"), "{error}");
    for arguments in [
        rig.guarded(&["disconnect", "aaeth1"]),
        vec!["profiles", "delete", "loop", "--yes"],
    ] {
        let (good, json) = rig.json(&arguments).await;
        assert!(!good);
        assert_eq!(
            json["problems"],
            serde_json::json!(["another change is being watched"])
        );
    }
    assert!(rig.fake.settings("loop").is_some());
    send(Signal::SIGTERM, child.id().unwrap());
    assert_eq!(child.wait().await.unwrap().code(), Some(1));
    rig.good(&rig.guarded(&["disconnect", "aaeth1"])).await;
}

#[tokio::test]
async fn signals_undo_changes() {
    for (signal, more) in [
        (Signal::SIGTERM, &[][..]),
        (Signal::SIGINT, &["--temporary"]),
        (Signal::SIGQUIT, &[]),
        (Signal::SIGHUP, &[]),
    ] {
        // Like a guard, this test may have been started by `nohup`.
        if has_signal("self", "SigIgn", signal) {
            eprintln!("skipped: {signal} is ignored");
            continue;
        }
        let rig = Rig::with_loopback().await;
        let before = (rig.fake.settings("loop"), rig.fake.applied("lo"));
        let address = rig.listener.local_addr().unwrap().to_string();
        let set = ["set", "lo", "ipv6.method=disabled", "--hold", "600"];
        let set = [&set[..], &["--retry", "0", "--check", &address], more].concat();
        let (child, mut lines) = rig.start(&set, "watching").await;
        assert_ne!(rig.fake.applied("lo"), before.1);
        // One failure does not end it.
        rig.fake.state().failing.insert("Reapply", 1);
        rig.fake.state().failing.insert("ActivateConnection", 1);
        send(signal, child.id().unwrap());
        let mut said = String::new();
        while let Some(line) = lines.next_line().await.unwrap() {
            said += &line;
        }
        let output = child.wait_with_output().await.unwrap();
        assert_eq!(output.status.code(), Some(1), "{said}");
        let shown = String::from_utf8(output.stdout).unwrap();
        assert!(shown.contains("Undone: told to stop."), "{shown}");
        assert!(shown.contains("Everything is as it was."), "{shown}");
        assert!(said.contains("cannot undo it yet"), "{said}");
        assert_eq!((rig.fake.settings("loop"), rig.fake.applied("lo")), before);
        assert_eq!(rig.stored(), [""; 0].map(PathBuf::from));
    }
}

#[tokio::test]
async fn guards_outlive_their_terminal_if_they_should() {
    let rig = Rig::with_loopback().await;
    let address = rig.listener.local_addr().unwrap().to_string();
    let set = ["set", "lo", "ipv6.method=disabled", "--hold", "600"];
    let set = [&set[..], &["--retry", "0", "--check", &address]].concat();
    // Like `nohup`.
    let tool = rig.command(&set);
    let tool = tool.as_std();
    let mut command = tokio::process::Command::new("sh");
    command
        .args(["-c", "trap '' HUP; exec \"$@\"", "sh"])
        .arg(tool.get_program())
        .args(tool.get_args())
        .envs(
            tool.get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        )
        .kill_on_drop(true);
    let (mut child, _lines) = Rig::wait_until(command, "watching").await;
    let process = child.id().unwrap();
    let name = process.to_string();
    assert!(has_signal(&name, "SigIgn", Signal::SIGHUP));
    // Nor does Ctrl-Z stop it.
    assert!(has_signal(&name, "SigCgt", Signal::SIGTSTP));
    for signal in [Signal::SIGHUP, Signal::SIGTSTP, Signal::SIGTERM] {
        send(signal, process);
    }
    assert_eq!(child.wait().await.unwrap().code(), Some(1));
    let method = rig.fake.applied("lo").get("ipv6.method").unwrap();
    assert_eq!(method.as_deref(), Some("link-local"));
}

#[tokio::test]
async fn guards_do_not_wait_for_those_who_look_at_them() {
    let rig = Rig::with_loopback().await;
    let before = (rig.fake.settings("loop"), rig.fake.applied("lo"));
    // A pipe that is full, like a terminal that stands still.
    let (reader, mut writer) = std::io::pipe().unwrap();
    let full = writer.try_clone().unwrap();
    std::thread::spawn(move || while writer.write_all(&[b'.'; 4096]).is_ok() {});
    let arguments = rig.guarded(&["set", "lo", "ipv4.addresses=192.0.2.9/24"]);
    let mut command = rig.command(&arguments);
    command.stdout(Stdio::piped()).stderr(full);
    let child = command.spawn().unwrap();
    drop(command);
    let output = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output());
    let output = output.await.expect("it has to end").unwrap();
    assert_eq!(output.status.code(), Some(1));
    let shown = String::from_utf8(output.stdout).unwrap();
    assert!(shown.contains("Everything is as it was."), "{shown}");
    assert_eq!((rig.fake.settings("loop"), rig.fake.applied("lo")), before);
    drop(reader);
}

#[tokio::test]
async fn what_an_undone_step_cut_is_waited_for() {
    let rig = Rig::new().await;
    let file = rig.file("before.json");
    rig.good(&["profiles", "save", &file]).await;
    for name in ["aaeth1", "wlan0"] {
        rig.good(&["disconnect", name, "--no-guard"]).await;
    }
    let before = rig.fake.calls().len();
    let other = support::listener().await;
    let address = other.local_addr().unwrap().to_string();
    let mut other = Some(other);
    rig.fake.state().hook = Some(Box::new(move |method| {
        if method == "ActivateConnection" {
            other.take();
        }
    }));
    let more = [
        "profiles", "restore", &file, "--grace", "0", "--check", &address,
    ];
    let (good, json) = rig.json(&rig.guarded(&more)).await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["undone", "undone"], "{json}");
    let reason = &json["steps"][1]["reason"];
    assert_eq!(reason["kind"], "not_ready", "{json}");
    assert!(text(&reason["detail"]).starts_with(&address), "{json}");
    // The second step was not made.
    let calls = rig.fake.calls().split_off(before);
    assert!(
        calls.iter().all(|call| !call.contains("wlan0")),
        "{calls:?}"
    );
}

#[tokio::test]
async fn signals_between_changes_are_noticed() {
    let rig = Rig::new().await;
    rig.fake.store(support::automatic("spare", "aaeth2"));
    // Both adapters were down, and are taken down again.
    let file = rig.file("down.json");
    for (interface, kind) in [("aaeth1", "Wired connection 1"), ("aaeth2", "spare")] {
        rig.fake.activate(kind, interface);
    }
    rig.good(&["profiles", "save", &file]).await;
    let json = std::fs::read_to_string(&file).unwrap();
    let mut json: serde_json::Value = serde_json::from_str(&json).unwrap();
    json["active"] = serde_json::json!({});
    json["down"] = serde_json::json!(["aaeth1", "aaeth2"]);
    std::fs::write(&file, json.to_string()).unwrap();

    // The signal comes when the tool looks for the next change.
    let process = Arc::new(Mutex::new(None));
    let to = Arc::clone(&process);
    let mut disconnected = false;
    rig.fake.state().hook = Some(Box::new(move |method| {
        disconnected |= method == "Disconnect";
        if disconnected
            && method == "ListConnections"
            && let Some(process) = to.lock().unwrap().take()
        {
            send(Signal::SIGINT, process);
        }
    }));
    let address = rig.listener.local_addr().unwrap().to_string();
    let restore = ["profiles", "restore", &file, "--json", "--hold", "1"];
    let mut command = rig.command(&[&restore[..], &["--check", &address]].concat());
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let child = child.unwrap();
    *process.lock().unwrap() = child.id();
    let output = child.wait_with_output().await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    let json = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(outcomes(&json)[0], "kept", "{json}");
    assert_eq!(rig.fake.active("aaeth1"), None);
    assert_eq!(
        rig.fake.active("aaeth2").as_deref(),
        Some("spare"),
        "{json}"
    );
}

#[tokio::test]
async fn a_restore_goes_on_after_a_change_that_failed() {
    let rig = Rig::with_loopback().await;
    let file = rig.file("before.json");
    rig.good(&["profiles", "save", &file]).await;
    for name in ["aaeth1", "wlan0"] {
        rig.good(&["disconnect", name, "--no-guard"]).await;
    }
    rig.good(&["set", "lo", "ethernet.mtu=1400", "--no-guard"])
        .await;
    // The kernel does not have the first of these.
    let (good, json) = rig
        .json(&rig.guarded(&["profiles", "restore", &file]))
        .await;
    assert!(!good);
    assert_eq!(outcomes(&json), ["undone", "kept", "undone"], "{json}");
    let mtu = rig.fake.applied("lo").get("ethernet.mtu").unwrap();
    assert_eq!(mtu, None);
    let problems = json["problems"].to_string();
    assert!(
        problems.contains("Still to do: use \\\"Wired connection 1\\\" on aaeth1"),
        "{problems}"
    );
}

#[tokio::test]
async fn profiles_of_the_same_name_are_both_restored() {
    let rig = Rig::new().await;
    for adapter in ["aaeth1", "aaeth2"] {
        let mut twin = support::automatic("twin", adapter);
        twin.set("connection.autoconnect", "no").unwrap();
        rig.fake.store(twin);
    }
    let file = rig.file("before.json");
    rig.good(&["profiles", "save", &file]).await;
    let before: Vec<_> = {
        let mut state = rig.fake.state();
        let profiles = &mut state.profiles;
        let all = profiles.iter().map(|one| one.settings.clone()).collect();
        for profile in profiles.iter_mut().skip(2) {
            profile.settings.set("ethernet.mtu", "1400").unwrap();
        }
        all
    };
    let shown = rig
        .good(&["profiles", "restore", &file, "--no-guard"])
        .await;
    assert!(shown.contains("The profiles are as they were."), "{shown}");
    let state = rig.fake.state();
    let now: Vec<_> = state
        .profiles
        .iter()
        .map(|one| one.settings.clone())
        .collect();
    assert_eq!(now, before);
}

#[tokio::test]
async fn profiles_are_deleted_when_asked_to() {
    let rig = Rig::new().await;
    let shown = rig.good(&["profiles", "delete", "home", "--yes"]).await;
    assert_eq!(shown, "\"home\" is deleted.\n");
    assert_eq!(rig.fake.calls(), ["delete home"]);
    assert_eq!(rig.stored().len(), 1);
}

#[tokio::test]
async fn deleting_what_can_hide_a_profile_on_disk_warns_too() {
    let hidden =
        "It can hide another version on disk, which is deleted too. Netplan rewrites all files";
    for (in_memory, generated, warned) in [(true, false, true), (true, true, false)] {
        let rig = Rig::new().await;
        {
            let mut state = rig.fake.state();
            let home = state.named("home");
            (home.in_memory, home.generated) = (in_memory, generated);
            if generated {
                home.disk = None;
            }
        }
        let error = rig.bad(&["profiles", "delete", "home"]).await;
        assert_eq!(error.contains(hidden), warned, "{error}");
        rig.good(&["profiles", "delete", "home", "--yes"]).await;
        assert_eq!(rig.fake.state().netplan_rewrites > 0, warned);
    }
    // It is not hidden, and known to be there.
    let rig = Rig::new().await;
    let error = rig.bad(&["profiles", "delete", "home"]).await;
    assert!(!error.contains("hide"), "{error}");
    assert!(error.contains("Netplan rewrites all files"), "{error}");
}

#[tokio::test]
async fn a_refused_deletion_is_not_the_last_change() {
    let rig = Rig::new().await;
    rig.good(&["set", "aaeth1", "ethernet.mtu=1400", "--no-guard"])
        .await;
    let files = rig.stored();
    rig.fake.state().denied.push("Delete");
    let shown = rig.bad(&["profiles", "delete", "home", "--yes"]).await;
    assert!(shown.contains("does not let this user"), "{shown}");
    assert_eq!(rig.stored(), files);
    rig.good(&["profiles", "restore", "--last", "--no-guard"])
        .await;
    let mtu = rig.fake.applied("aaeth1").get("ethernet.mtu").unwrap();
    assert_eq!(mtu, None);
}

#[tokio::test]
async fn what_cannot_be_watched_prints_a_document_too() {
    let rig = Rig::new().await;
    for (arguments, what) in [
        (&["wifi", "on"][..], "turn WiFi on"),
        (&["wifi", "off", "--yes"], "turn WiFi off"),
        (&["profiles", "delete", "home", "--yes"], "delete \"home\""),
    ] {
        let (good, json) = rig.json(arguments).await;
        assert!(good, "{json}");
        assert_eq!(outcomes(&json), ["made"]);
        assert_eq!(json["steps"][0]["what"], what);
        assert_eq!(json["notes"].as_array().unwrap().len(), 1);
    }
    // Only deleting leaves something to go back to.
    assert_eq!(rig.stored().len(), 1);
}

#[tokio::test]
async fn commands_that_cannot_begin_print_a_document() {
    let rig = Rig::new().await;
    let set = ["set", "aaeth1", "ipv6.method=disabled"];
    for (arguments, wanted) in [
        (
            [&set[..], &["--ignore", "rooter"]].concat(),
            "is not watched anyway",
        ),
        (vec!["profiles", "delete", "nothing", "--yes"], "no profile"),
        (vec!["profiles", "delete", "home"], "--yes"),
        (vec!["wifi", "off"], "--yes"),
    ] {
        let (good, json) = rig.json(&arguments).await;
        assert!(!good);
        assert_eq!(outcomes(&json), [""; 0]);
        let problem = text(&json["problems"][0]);
        assert!(problem.contains(wanted), "{problem}");
    }
    // Neither the file nor NetworkManager.
    std::fs::remove_file(rig.file("network.json")).unwrap();
    let (good, json) = rig.json(&["apply", "--dry-run"]).await;
    assert!(!good);
    assert_eq!(json["dry_run"], true);
    std::fs::write(rig.file("network.json"), LAYOUT).unwrap();
    let mut command = rig.command(&["apply", "--json"]);
    command.env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus");
    let output = command.output().await.unwrap();
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["problems"].as_array().unwrap().len(), 1, "{json}");
}

#[tokio::test]
async fn properties_are_listed_without_anything_else() {
    let rig = Rig::new().await;
    std::fs::remove_file(rig.file("network.json")).unwrap();
    let shown = rig.good(&["properties"]).await;
    assert!(shown.contains("ipv4.never-default"), "{shown}");
    // A file that was named has to be there.
    for arguments in [
        &["apply"][..],
        &["profiles", "list"],
        &["disconnect", "aaeth1"],
    ] {
        let error = rig.bad(arguments).await;
        assert!(error.contains("network.json"), "{error}");
    }
    assert_eq!(rig.fake.calls(), [""; 0]);
}

#[tokio::test]
async fn storing_an_idle_profile_does_not_claim_that_its_adapter_was_left_alone() {
    for guarded in [false, true] {
        let rig = Rig::new().await;
        rig.fake.store(support::automatic("spare", "aaeth2"));
        rig.fake.make_generated("spare");
        assert_eq!(rig.fake.active("aaeth2"), None);
        let set = ["set", "spare", "ipv6.method=auto"];
        let shown = match guarded {
            true => rig.good(&rig.guarded(&set)).await,
            false => rig.good(&[&set[..], &["--no-guard"]].concat()).await,
        };
        assert_eq!(rig.fake.active("aaeth2").as_deref(), Some("spare"));
        assert!(!shown.contains("left alone"), "{shown}");
        assert!(shown.contains("by itself"), "{shown}");
    }
}
