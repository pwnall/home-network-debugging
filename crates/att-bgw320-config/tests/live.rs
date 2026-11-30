//! The library against the real gateway. Ignored unless asked for.
//!
//! * `just gateway-test-read` only reads, and has the gateway ping a host.
//! * `just gateway-test-write` also changes settings that do not affect the network, and changes them
//!   back. It compares all settings before and after.
//!
//! The README has the strategy. These tests never touch anything that could cut the connection, so they
//! are safe to run from afar.

use std::future::pending;
use std::path::{Path, PathBuf};
use std::time::Duration;

use att_bgw320_config::actions::{NetworkTest, PingSummary, Prefer, Step};
use att_bgw320_config::error::Aftermath;
use att_bgw320_config::guard::{ConnectionCheck, Probe};
use att_bgw320_config::monitor::Interval;
use att_bgw320_config::{
    AccessCode, Change, Document, Error, Gateway, Guard, Guarded, Page, SessionStore, Snapshot,
};
use tokio::net::TcpListener;

/// The name that write tests give to what they add.
const MARK: &str = "zz-test";

fn data() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data")
}

/// A client with the session that all live tests share.
fn gateway() -> Gateway {
    let text = std::fs::read_to_string(data().join("network.json")).expect("data/network.json");
    let json: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    let host = json["gateway"]["ip"].as_str().expect("gateway.ip");
    let code = json["gateway"]["access-code"]
        .as_str()
        .expect("gateway.access-code");
    let path = SessionStore::default_path(host, "test").expect("a private directory");
    let store = SessionStore::open(&path, || ()).expect("a session file");
    Gateway::new(host, Some(AccessCode::new(code)))
        .expect("a client")
        .with_session(store)
}

/// A client with a session of its own, whose view of the settings is certainly fresh.
fn fresh_gateway() -> Gateway {
    let text = std::fs::read_to_string(data().join("network.json")).expect("data/network.json");
    let json: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    let host = json["gateway"]["ip"].as_str().expect("gateway.ip");
    let code = json["gateway"]["access-code"]
        .as_str()
        .expect("gateway.access-code");
    Gateway::new(host, Some(AccessCode::new(code))).expect("a client")
}

#[tokio::test]
#[ignore = "talks to the real gateway"]
async fn read_all_pages() {
    let mut gateway = gateway();
    for &page in Page::ALL.iter().filter(|&&page| page != Page::Login) {
        let doc = gateway
            .read(page)
            .await
            .unwrap_or_else(|e| panic!("{page}: {e}"));
        assert!(!doc.sections.is_empty(), "{page}");
    }
}

#[tokio::test]
#[ignore = "talks to the real gateway"]
async fn read_status() {
    let mut gateway = gateway();
    let facts = gateway.facts().await.unwrap();
    assert!(facts.unread.is_empty(), "{:?}", facts.unread);
    assert!(facts.wan.unwrap().up);
    assert!(!gateway.devices().await.unwrap().is_empty());
    gateway.logs().await.unwrap();
}

#[tokio::test]
#[ignore = "talks to the real gateway"]
async fn read_samples_show_traffic() {
    let mut gateway = gateway();
    let first = gateway.sample(false).await.unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let second = gateway.sample(false).await.unwrap();
    let interval = Interval::between(&first, &second);
    // This test itself is traffic, although it does not cross the WAN.
    assert!(second.ports[0].rx.packets > first.ports[0].rx.packets);
    assert!(
        interval
            .down_mbps
            .is_some_and(|mbps| (0.0..10_000.0).contains(&mbps))
    );
    assert!(second.uptime > first.uptime);
}

#[tokio::test]
#[ignore = "talks to the real gateway"]
async fn read_ping() {
    let mut gateway = gateway();
    let output = gateway
        .network_test(NetworkTest::Ping, "8.8.8.8", Prefer::Ipv4)
        .await
        .unwrap();
    assert_eq!(PingSummary::parse(&output).unwrap().sent, 5);
    let checks = gateway.diagnose().await.unwrap();
    assert!(checks.len() >= 8, "{checks:?}");
}

fn saved_settings(test: &str) -> PathBuf {
    data().join(format!("gateway-before-{test}.json"))
}

/// Reads all settings, and stores them where a person can find them. A file that is there already is from a
/// test that did not clean up after itself.
async fn before(gateway: &mut Gateway, test: &str) -> Snapshot {
    let path = saved_settings(test);
    assert!(
        !path.exists(),
        "an earlier run may have left changes behind. Look at `settings diff {0}`, undo them, and delete {0}",
        path.display()
    );
    let snapshot = gateway.snapshot().await.unwrap();
    std::fs::write(&path, serde_json::to_string_pretty(&snapshot).unwrap()).unwrap();
    snapshot
}

/// Checks that all settings are what they were, as seen by a session that has no old view of them.
async fn unchanged(before: &Snapshot, test: &str) {
    let after = fresh_gateway().snapshot().await.unwrap();
    let diffs: Vec<_> = before.diff(&after);
    let path = saved_settings(test);
    assert!(
        diffs.is_empty(),
        "the test left changes behind: {diffs:?}. To undo them: `settings restore {}`. Lists are not \
         restored: remove a leftover {MARK} with `form services @Remove_...`",
        path.display()
    );
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
#[ignore = "changes settings of the real gateway, and changes them back"]
async fn write_checkbox() {
    let mut gateway = gateway();
    let snapshot = before(&mut gateway, "checkbox").await;
    let page = Page::EventNotifications;
    let old = snapshot.pages[page.name()].fields["bbevent"].clone();
    let new = if old == "on" { "off" } else { "on" };
    let applied = gateway.apply(page, &[Change::new("bbevent", new)]).await;
    let seen = fresh_gateway().settings(page).await;
    let restored = gateway.apply(page, &[Change::new("bbevent", old)]).await;
    restored.unwrap();
    let applied = applied.unwrap();
    assert_eq!(applied.diffs.len(), 1);
    assert_eq!(applied.message.as_deref(), Some("Changes saved"));
    assert_eq!(seen.unwrap().fields["bbevent"].value, new);
    unchanged(&snapshot, "checkbox").await;
}

#[tokio::test]
#[ignore = "changes settings of the real gateway, and changes them back"]
async fn write_refused_change_is_rolled_back() {
    let mut gateway = gateway();
    let snapshot = before(&mut gateway, "refused").await;
    assert_eq!(
        snapshot.pages["syslog"].fields["syslog"], "off",
        "syslog is in use"
    );
    // Without an address, the gateway refuses, but turns syslog on.
    let error = gateway
        .apply(Page::Syslog, &[Change::new("syslog", "on")])
        .await
        .unwrap_err();
    let Error::Rejected { outcome, .. } = &error else {
        panic!("{error}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack(_)), "{outcome}");
    unchanged(&snapshot, "refused").await;
}

#[tokio::test]
#[ignore = "changes settings of the real gateway, and changes them back"]
async fn write_list_entry() {
    let mut gateway = gateway();
    let page = Page::CustomServices;
    let remove_buttons = |doc: &Document| -> Vec<Step> {
        doc.forms
            .iter()
            .flat_map(|form| &form.buttons)
            .filter(|button| button.name.starts_with("Remove_"))
            .map(|button| Step::Press(button.name.clone()))
            .collect()
    };
    // Otherwise it would not be clear which button belongs to the new entry.
    let existing = remove_buttons(&gateway.read(page).await.unwrap());
    assert!(
        existing.is_empty(),
        "there are services already, so nothing was added"
    );
    let snapshot = before(&mut gateway, "list").await;
    let set = |name: &str, value: &str| Step::Set(Change::new(name, value));
    let steps = [
        set("Service", MARK),
        set("extMinPort", "50123"),
        set("extMaxPort", "50123"),
        set("intStartPort", "50123"),
        set("protocol", "tcp"),
        Step::Press("Add".to_owned()),
    ];
    // A definition does nothing until it is assigned to a device.
    let added = gateway.run_steps(page, &steps).await;
    let entries = gateway.settings(page).await;
    let remove = remove_buttons(&gateway.read(page).await.unwrap());
    let removed = gateway.run_steps(page, &remove).await;
    added.unwrap();
    removed.unwrap();
    let entries = entries.unwrap().entries;
    assert!(entries.iter().any(|row| row[0] == MARK), "{entries:?}");
    unchanged(&snapshot, "list").await;
}

#[tokio::test]
#[ignore = "changes settings of the real gateway, and changes them back"]
async fn write_guarded_change_is_undone() {
    let mut gateway = gateway();
    let snapshot = before(&mut gateway, "guard").await;
    let page = Page::EventNotifications;
    let old = &snapshot.pages[page.name()].fields["bbevent"];
    let new = if old == "on" { "off" } else { "on" };
    // Stands for a connection that the change breaks.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guard = Guard {
        hold: Duration::from_secs(60),
        grace: Duration::from_secs(3),
        retry: Duration::from_secs(10),
        checks: vec![ConnectionCheck {
            name: "test".to_owned(),
            probes: vec![Probe::tcp(listener.local_addr().unwrap())],
        }],
    };
    let mut listener = Some(listener);
    let result = gateway
        .apply_guarded(
            page,
            &[Change::new("bbevent", new)],
            &guard,
            pending(),
            |text| {
                eprintln!("Guard: {text}.");
                if text.starts_with("changed") {
                    listener.take();
                }
            },
        )
        .await
        .unwrap();
    let Guarded::Undone { outcome, .. } = result else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack(_)), "{outcome}");
    unchanged(&snapshot, "guard").await;
}
