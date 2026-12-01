//! The library against the real switches. Ignored unless asked for.
//!
//! * `just switch-test-read` only reads, and has a switch ping this computer.
//! * `just switch-test-backup` has a switch write its flash to a file twice, to see whether the files are the
//!   same.
//! * `just switch-test-write` also changes settings that do not affect the network, and changes them back.
//!
//! The README has the strategy. Nothing here touches what could cut a connection. What changes settings only
//! touches the second switch, which no Nest unit is connected to, unless `SWITCH_KEY` says otherwise.

use std::collections::BTreeSet;
use std::future::pending;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::TcpListener;
use trendnet_teg3102ws_config::actions::PingSummary;
use trendnet_teg3102ws_config::guard::{ConnectionCheck, UndoReason};
use trendnet_teg3102ws_config::monitor::Interval;
use trendnet_teg3102ws_config::{
    Aftermath, Area, Change, Config, Consent, Error, Guard, Guarded, PortId, Snapshot, Store,
    Switch,
};

/// What write tests leave behind if they fail.
const MARK: &str = "zz-test";

const SWITCHES: [&str; 2] = ["switch", "switch2"];

fn data() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data")
}

/// A client with a session of its own, that may only read.
fn reader(key: &str) -> Switch {
    let config = Config::read(&data().join("network.json")).expect("data/network.json");
    let entry = config.switch(key).expect("the switch");
    let route = config.route(&entry, None).expect("a route");
    let directory = Store::default_directory().expect("a home directory");
    Switch::new(key, route, entry.login)
        .expect("a client")
        // Also keeps a wrong password from being tried by every test.
        .with_store(Store::open(&directory, key).expect("a memory"))
        .expecting(entry.mac)
}

fn key() -> String {
    std::env::var("SWITCH_KEY").unwrap_or_else(|_| "switch2".to_owned())
}

fn writer() -> Switch {
    reader(&key()).allow_changes()
}

/// What the switch says about uploads and writes while there are none was not seen before. If it is something else than
/// expected, `firmware install` refuses to work.
#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_firmware_is_understood() {
    for key in SWITCHES {
        let mut switch = reader(key);
        let status = switch.firmware_status().await.unwrap();
        println!(
            "{key}: runs {:?}; partitions {:?}; writing {:?}; uploads {:?}; obstacles {:?}",
            status.version,
            status.partitions,
            status.upgrade,
            status.upload,
            status.obstacles()
        );
        assert!(status.unread.is_empty(), "{key}: {:?}", status.unread);
        assert!(status.upgrade.says().unwrap().is_idle(), "{key}");
        assert!(status.upload.says().unwrap().is_idle(), "{key}");
    }
}

#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_identities_differ() {
    let mut macs = BTreeSet::new();
    for key in SWITCHES {
        let mut switch = reader(key);
        let identity = switch.recognize().await.unwrap();
        // Both through an adapter of their own.
        assert!(switch.route().interface().is_some(), "{key}");
        assert!(macs.insert(identity.mac), "both keys lead to one switch");
        let own = switch.own_port().await.unwrap();
        println!(
            "{key}: firmware {:?}, this computer is at port {own:?}",
            identity.firmware
        );
        assert!(
            own.is_some(),
            "{key}: this computer's address is in no MAC table"
        );
    }
}

/// Answers what HTTP status refusals have, and which areas there are.
#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_every_area() {
    for key in SWITCHES {
        let mut switch = reader(key);
        for &area in Area::ALL {
            match switch.read(area).await {
                // Shown as it is in any case. Everything else only finds it under this name.
                Ok(_) => {
                    let (_, answer) = switch.capture(area).await.unwrap();
                    let contents = answer["restful_res"].as_object().unwrap();
                    let names: Vec<_> = contents.keys().collect();
                    assert!(
                        contents.contains_key(area.key()),
                        "{key} {area}: there is no {}, but {names:?}",
                        area.key()
                    );
                }
                Err(error @ Error::Unavailable { .. }) => {
                    let (status, _) = switch.capture(area).await.unwrap();
                    println!("{key}: {error}, HTTP status {status}");
                }
                Err(error) => panic!("{key} {area}: {}", error.chain()),
            }
        }
        assert_eq!(switch.logins(), 1, "{key}: sessions end early");
    }
}

#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_status() {
    for key in SWITCHES {
        let mut switch = reader(key);
        let facts = switch.facts(&[]).await.unwrap();
        assert!(facts.unread.is_empty(), "{key}: {:?}", facts.unread);
        assert!(
            facts.ports.iter().any(|port| port.up == Some(true)),
            "{key}"
        );
        println!(
            "{key}: sensor {:?}, root {:?}",
            facts.board,
            facts.tree.map(|tree| tree.root)
        );
        for (port, module) in &facts.sfps {
            println!("{key}: port {port}: {module:?}");
        }
    }
}

/// Also prints the uptime. As long as nobody sets the clock, it is the time since the clock's beginning of 2000.
///
/// Does not judge the clock in the first ten minutes after a start. It jumped or stood in those, see the docs.
#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_clocks_run() {
    for key in SWITCHES {
        let mut switch = reader(key);
        let first = switch.clock().await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let second = switch.clock().await.unwrap();
        let uptime_s = switch.system().await.unwrap().uptime_s;
        println!("{key}: {second:?}, up for {uptime_s:?}");
        let passed = second.unix_time - first.unix_time;
        let is_settled = uptime_s.is_some_and(|it| it > 600);
        assert!(
            !is_settled || (2..=5).contains(&passed),
            "{key}: {first:?}, {second:?}"
        );
    }
}

#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_counters_grow() {
    for key in SWITCHES {
        let mut switch = reader(key);
        let first = switch.sample().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        let second = switch.sample().await.unwrap();
        println!("{key}: more than 32 bits: {:?}", second.wide_counters());
        let interval = Interval::between(&first, &second, second.wide_counters());
        println!("{key}: {:?}", interval.events);
        // This test itself is traffic.
        let own = switch.own_port().await.unwrap().unwrap();
        let traffic = interval.ports.iter().find(|port| port.port == own).unwrap();
        assert!(traffic.rx.frames > Some(0), "{key}: {traffic:?}");
        assert!(second.uptime_s > first.uptime_s, "{key}");
    }
}

#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_snapshots_are_stable() {
    for key in SWITCHES {
        let first = reader(key).snapshot().await.unwrap();
        let second = reader(key).snapshot().await.unwrap();
        let diffs = first.compare(&second);
        // What differs is a state rather than a setting. Add it to `states` in src/area.rs.
        assert!(diffs.is_empty(), "{key}: {diffs:?}");
        assert!(first.failed.is_empty(), "{key}: {:?}", first.failed);
        println!("{key}: missing {:?}", first.missing);
    }
}

/// Answers whether sessions can exist side by side, and whether a logout ends others.
#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_sessions() {
    let (mut one, mut other) = (reader("switch2"), reader("switch2"));
    one.system().await.unwrap();
    other.system().await.unwrap();
    one.system().await.unwrap();
    println!(
        "a second login ends the first session: {}",
        one.logins() > 1
    );
    let before = one.logins();
    other.logout().await.unwrap();
    one.system().await.unwrap();
    println!("a logout ends other sessions: {}", one.logins() > before);
}

#[tokio::test]
#[ignore = "talks to the real switches"]
async fn read_ping() {
    let mut switch = reader("switch2");
    let (local, _) = switch.route().local().expect("the adapter's address");
    let output = switch.ping(&local.to_string()).await.unwrap();
    println!("{output}");
    assert!(PingSummary::parse(&output).unwrap().sent > 0);
}

/// Takes seven minutes.
#[tokio::test]
#[ignore = "talks to the real switches, for minutes"]
async fn slow_session_is_extended() {
    let mut switch = reader("switch2");
    for _ in 0..14 {
        switch.system().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
    assert_eq!(switch.logins(), 1);
}

/// Has to hold before a comparison of backups means anything, as `flash save --compare` makes one.
#[tokio::test]
#[ignore = "has the real switch write its flash to a file"]
async fn backup_is_repeatable() {
    let mut switch = writer();
    let first = switch.backup().await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let second = switch.backup().await.unwrap();
    println!("{} and {} bytes", first.len(), second.len());
    // The bytes differ, as the header has a time.
    assert_eq!(
        Switch::same_backup(&first, &second),
        Some(true),
        "two backups differ without a change"
    );
}

fn stored(test: &str) -> PathBuf {
    data().join(format!("switch-before-{test}.json"))
}

/// Reads all settings, and stores them where a person can find them. A file that is there already is from a
/// test that did not clean up after itself.
async fn before(switch: &mut Switch, test: &str) -> Snapshot {
    let path = stored(test);
    assert!(
        !path.exists(),
        "an earlier run may have left changes behind. Look at `settings diff {0}`, undo them, and delete {0}",
        path.display()
    );
    let snapshot = switch.snapshot().await.unwrap();
    std::fs::write(&path, serde_json::to_string_pretty(&snapshot).unwrap()).unwrap();
    snapshot
}

/// Checks that all settings are what they were, as seen by another session.
async fn unchanged(before: &Snapshot, test: &str) {
    let after = reader(&key()).snapshot().await.unwrap();
    // Also areas that are not there any more.
    let diffs = before.compare(&after);
    let path = stored(test);
    assert!(
        diffs.is_empty(),
        "the test left changes behind: {diffs:?}. To undo them: `settings restore {}`, or a power cycle",
        path.display()
    );
    std::fs::remove_file(path).unwrap();
}

async fn set(switch: &mut Switch, changes: &[Change]) -> Result<(), Error> {
    let plan = switch.plan(changes, Consent::default()).await?;
    switch.apply(&plan, pending(), |_| {}).await.map(drop)
}

/// A copper port without a link, at which no device was seen.
async fn unused_port(switch: &mut Switch) -> PortId {
    let fiber = switch.system().await.unwrap().fiber_ports();
    let macs = switch.mac_table().await.unwrap();
    let ports = switch.ports().await.unwrap();
    ports
        .iter()
        .filter(|port| port.up == Some(false) && port.port.physical().is_some())
        .map(|port| port.port)
        .find(|port| !fiber.contains(port) && !macs.iter().any(|entry| entry.port == Some(*port)))
        .expect("an unused port")
}

#[tokio::test]
#[ignore = "changes settings of a real switch, and changes them back"]
async fn write_contact() {
    let mut switch = writer();
    let snapshot = before(&mut switch, "contact").await;
    let old = snapshot.areas["system"]["systemContact"]
        .as_str()
        .unwrap()
        .to_owned();
    let change = |value: &str| [Change::new(Area::System, "systemContact", value)];
    let changed = set(&mut switch, &change(MARK)).await;
    let seen = reader(&key()).settings(Area::System).await;
    let restored = set(&mut switch, &change(&old)).await;
    restored.unwrap();
    changed.unwrap();
    assert_eq!(seen.unwrap().get(None, "systemContact").unwrap(), MARK);
    unchanged(&snapshot, "contact").await;
}

#[tokio::test]
#[ignore = "changes settings of a real switch, and changes them back"]
async fn write_description_of_an_unused_port() {
    let mut switch = writer();
    let snapshot = before(&mut switch, "description").await;
    let port = unused_port(&mut switch).await;
    let old = snapshot.areas["ports"][&format!("{port}.description")].clone();
    let old = old.as_str().unwrap_or_default().to_owned();
    let change = |value: &str| [Change::of_port(Area::Ports, port, "description", value)];
    let changed = set(&mut switch, &change(MARK)).await;
    let seen = reader(&key()).settings(Area::Ports).await;
    let restored = set(&mut switch, &change(&old)).await;
    restored.unwrap();
    changed.unwrap();
    assert_eq!(seen.unwrap().get(Some(port), "description").unwrap(), MARK);
    unchanged(&snapshot, "description").await;
}

/// Answers how a refusal looks, and whether what came before it stays.
#[tokio::test]
#[ignore = "changes settings of a real switch, and changes them back"]
async fn write_refused_change_is_rolled_back() {
    let mut switch = writer();
    let snapshot = before(&mut switch, "refused").await;
    let port = unused_port(&mut switch).await;
    // A copper port does not have that speed.
    let changes = [
        Change::of_port(Area::Ports, port, "description", MARK),
        Change::of_port(Area::Ports, port, "linkSpeedConf", "10G"),
    ];
    let plan = switch
        .plan(
            &changes,
            Consent {
                own_port: true,
                ..Consent::default()
            },
        )
        .await
        .unwrap();
    let error = switch
        .apply(&plan, pending(), |text| println!("{text}"))
        .await
        .unwrap_err();
    println!("{}", error.chain());
    assert!(error.aftermath().is_some_and(Aftermath::is_good), "{error}");
    unchanged(&snapshot, "refused").await;
}

#[tokio::test]
#[ignore = "changes settings of a real switch, and changes them back"]
async fn write_guarded_change_is_undone() {
    let mut switch = writer();
    let snapshot = before(&mut switch, "guard").await;
    let changes = [Change::new(Area::System, "systemContact", MARK)];
    let plan = switch.plan(&changes, Consent::default()).await.unwrap();
    // Stands for a connection that the change breaks.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guard = Guard {
        hold: Duration::from_secs(120),
        grace: Duration::from_secs(3),
        checks: vec![ConnectionCheck::device(
            "test",
            listener.local_addr().unwrap(),
            None,
        )],
    };
    let mut listener = Some(listener);
    let result = switch
        .apply_guarded(&plan, &guard, pending(), |text| {
            println!("{text}");
            if text.starts_with("changed;") {
                listener.take();
            }
        })
        .await
        .unwrap();
    let Guarded::Undone {
        reason: UndoReason::Harm(_),
        outcome,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    unchanged(&snapshot, "guard").await;
}
