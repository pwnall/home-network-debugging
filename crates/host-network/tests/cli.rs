//! The tool against a fake NetworkManager.

mod support;

use std::path::PathBuf;
use std::process::Output;

use support::{Fake, cidr};
use tempfile::TempDir;
use tokio::process::Command;

const LAYOUT: &str = r#"{
    "primary": {
        "eth-main": { "interface": "eth1", "ip": "192.0.2.2" },
        "eth-spare": { "interface": "eth2", "ip": "198.51.100.2" }
    },
    "switch": { "ip": "192.0.2.1" },
    "wifi": { "ap-name": "network", "password": "the password" },
    "backup-wifi": { "ap-name": "other network", "password": "the other password" }
}"#;

struct Rig {
    fake: Fake,
    directory: TempDir,
}

impl Rig {
    fn new() -> Self {
        let fake = Fake::new();
        let directory = tempfile::tempdir().unwrap();
        fake.listen(&directory.path().join("bus"));
        std::fs::write(directory.path().join("network.json"), LAYOUT).unwrap();
        Self { fake, directory }
    }

    fn file(&self, name: &str) -> String {
        self.directory
            .path()
            .join(name)
            .to_str()
            .unwrap()
            .to_owned()
    }

    async fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_host-network"))
            .args(["--config", &self.file("network.json")])
            .args(arguments)
            // The real NetworkManager must not be reached.
            .env(
                "DBUS_SYSTEM_BUS_ADDRESS",
                format!("unix:path={}", self.file("bus")),
            )
            .env("XDG_STATE_HOME", self.file("state"))
            .output()
            .await
            .unwrap()
    }

    async fn good(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments).await;
        let text = String::from_utf8(output.stdout).unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{arguments:?}: {text}{error}");
        text
    }

    /// Runs a command that has to fail, and returns what it says about that.
    async fn bad(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments).await;
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{arguments:?}: {error}");
        error + &String::from_utf8(output.stdout).unwrap()
    }

    fn stored(&self) -> Vec<PathBuf> {
        let directory = self.directory.path().join("state/host-network");
        let entries = std::fs::read_dir(directory).into_iter().flatten();
        entries.map(|entry| entry.unwrap().path()).collect()
    }
}

#[tokio::test]
async fn profiles_are_listed_without_passwords() {
    let rig = Rig::new();
    let text = rig.good(&["profiles", "list"]).await;
    assert!(text.contains("Wired connection 1  ethernet"), "{text}");
    let json = rig.good(&["profiles", "list", "--json"]).await;
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 2);
    assert!(!json.to_string().contains("the password"));
    let shown = rig.good(&["profiles", "show", "wlan0"]).await;
    assert!(shown.contains("wifi.ssid = network"), "{shown}");
    assert!(!shown.contains("the password"), "{shown}");
}

#[tokio::test]
async fn dry_runs_change_nothing() {
    let rig = Rig::new();
    rig.fake.store(support::automatic("spare", "eth2"));
    for arguments in [
        &["set", "eth1", "ipv6.method=disabled", "--dry-run"][..],
        &[
            "set",
            "eth1",
            "ipv6.method=disabled",
            "--temporary",
            "--dry-run",
        ],
        &["apply", "--dry-run"],
        &["use", "spare", "--dry-run"],
        &["disconnect", "eth1", "--dry-run"],
        &["wifi", "use", "backup-wifi", "--dry-run"],
    ] {
        let text = rig.good(arguments).await;
        assert!(text.starts_with("Would "), "{text}");
    }
    assert_eq!(rig.fake.calls(), [""; 0]);
    assert_eq!(rig.stored(), [""; 0].map(PathBuf::from));
}

#[tokio::test]
async fn mistakes_change_nothing() {
    let rig = Rig::new();
    for (arguments, wanted) in [
        (
            &["set", "eth1", "ipv4.method=static"][..],
            "it takes auto, manual",
        ),
        (
            &["set", "eth1", "ip4.method=auto"],
            "Similar ones: ipv4.method",
        ),
        (
            &["set", "eth1", "ipv4.method"],
            "not of the form NAME=VALUE",
        ),
        (&["set", "eth7", "ipv4.method=auto"], "there is no profile"),
        (
            &["set", "eth2", "ipv4.method=auto"],
            "eth2 does not use a profile",
        ),
        (&["apply", "eth-nothing"], "has no \"eth-nothing\""),
        (&["use", "nothing"], "there is no profile"),
        (&["disconnect", "eth7"], "there is no network adapter"),
        (&["wifi", "use", "nothing"], "no WiFi network"),
        (&["wifi", "off"], "--yes"),
        (&["profiles", "delete", "home"], "--yes"),
        (&["profiles", "restore", "--last"], "cannot read"),
    ] {
        let error = rig.bad(arguments).await;
        assert!(error.contains(wanted), "{arguments:?}: {error}");
    }
    assert_eq!(rig.fake.calls(), [""; 0]);
}

#[tokio::test]
async fn secrets_are_not_repeated_in_errors() {
    let rig = Rig::new();
    rig.fake.state().denied.push("Update2");
    let error = rig
        .bad(&[
            "set",
            "home",
            "wifi-security.psk=a new password",
            "--no-guard",
        ])
        .await;
    assert!(error.contains("does not let this user"), "{error}");
    assert!(!error.contains("a new password"), "{error}");
}

#[tokio::test]
async fn ports_are_set_up_and_put_back() {
    let rig = Rig::new();
    let text = rig.good(&["apply", "--no-guard"]).await;
    assert!(
        text.contains("ipv4.addresses: (not set) -> 192.0.2.2/24"),
        "{text}"
    );
    assert_eq!(rig.fake.applied("eth1").addresses(), [cidr("192.0.2.2/24")]);
    assert_eq!(rig.fake.active("eth2").as_deref(), Some("eth-spare"));
    let text = rig.good(&["apply", "--no-guard"]).await;
    assert_eq!(
        text,
        "eth-main is as it should be.\neth-spare is as it should be.\n"
    );

    let mut files = rig.stored();
    files.sort();
    let first = files[0].to_str().unwrap();
    let diff = rig.good(&["profiles", "diff", first]).await;
    assert!(diff.contains("eth-spare: added"), "{diff}");
    assert!(
        diff.contains("eth2: uses eth-spare instead of nothing"),
        "{diff}"
    );
    let text = rig
        .good(&["profiles", "restore", first, "--no-guard"])
        .await;
    assert!(text.contains("The profiles are as they were."), "{text}");
    assert_eq!(rig.fake.applied("eth1").addresses(), []);
    assert_eq!(rig.fake.active("eth2"), None);
}

#[tokio::test]
async fn the_last_change_can_be_taken_back() {
    let rig = Rig::new();
    rig.good(&["set", "eth1", "ipv6.method=disabled", "--no-guard"])
        .await;
    assert_eq!(
        rig.fake
            .applied("eth1")
            .get("ipv6.method")
            .unwrap()
            .unwrap(),
        "disabled"
    );
    rig.good(&["profiles", "restore", "--last", "--no-guard"])
        .await;
    assert_eq!(
        rig.fake
            .applied("eth1")
            .get("ipv6.method")
            .unwrap()
            .unwrap(),
        "auto"
    );
}

#[tokio::test]
async fn temporary_settings_do_not_change_the_profile() {
    let rig = Rig::new();
    rig.good(&[
        "set",
        "eth-main",
        "ipv6.method=link-local",
        "--temporary",
        "--no-guard",
    ])
    .await;
    assert_eq!(
        rig.fake
            .applied("eth1")
            .get("ipv6.method")
            .unwrap()
            .unwrap(),
        "link-local"
    );
    let stored = rig.fake.settings("Wired connection 1").unwrap();
    assert_eq!(stored.get("ipv6.method").unwrap().unwrap(), "auto");
}

#[tokio::test]
async fn networks_are_joined() {
    let rig = Rig::new();
    let text = rig.good(&["wifi", "use", "wifi"]).await;
    assert_eq!(text, "wifi is in use already.\n");
    let text = rig
        .good(&["wifi", "use", "backup-wifi", "--no-guard"])
        .await;
    assert!(!text.contains("the other password"), "{text}");
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("backup-wifi"));
    rig.good(&["wifi", "use", "wifi", "--no-guard"]).await;
    assert_eq!(rig.fake.active("wlan0").as_deref(), Some("home"));
}

#[tokio::test]
async fn changes_without_an_effect_on_this_computer_are_undone() {
    let rig = Rig::new();
    let before = rig.fake.settings("Wired connection 1");
    // This computer has no eth1, so that its kernel never has the address. Without the Internet, nothing is
    // even tried.
    let text = rig
        .bad(&[
            "set",
            "eth1",
            "ipv4.method=manual",
            "ipv4.addresses=192.0.2.9/24",
            "--settle",
            "1",
        ])
        .await;
    assert!(
        text.contains("Undone") || text.contains("nothing works"),
        "{text}"
    );
    assert_eq!(rig.fake.settings("Wired connection 1"), before);
    assert_eq!(rig.fake.applied("eth1").addresses(), []);
}

#[tokio::test]
async fn profiles_are_deleted_when_asked_to() {
    let rig = Rig::new();
    rig.good(&["profiles", "delete", "home", "--yes"]).await;
    assert_eq!(rig.fake.calls(), ["delete home"]);
    assert_eq!(rig.stored().len(), 1);
}

#[tokio::test]
async fn properties_are_listed_without_anything_else() {
    let rig = Rig::new();
    std::fs::remove_file(rig.file("network.json")).unwrap();
    let text = rig.good(&["properties"]).await;
    assert!(text.contains("ipv4.never-default"), "{text}");
    let error = rig.bad(&["apply"]).await;
    assert!(error.contains("network.json"), "{error}");
}
