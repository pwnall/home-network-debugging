//! The parsers against answers that were captured from real switches.
//!
//! Captured answers are private, so they are not in the repository. `trendnet-teg3102ws-config capture` writes
//! them to `data/switch-answers`. Without them, only the fake switch is tested, so that it stays like a real one.

mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;
use support::FakeSwitch;
use trendnet_teg3102ws_config::area::{HIDDEN, Use, is_secret};
use trendnet_teg3102ws_config::clock::parse_time;
use trendnet_teg3102ws_config::settings::AreaSettings;
use trendnet_teg3102ws_config::status::{
    Counters, Load, LogEntry, LoopState, MacEntry, PortStatus, SpanningTree, StpPort, SystemInfo,
};
use trendnet_teg3102ws_config::{Area, PortId};

/// Error codes of areas that the switch does not have, or not in its current mode.
const UNAVAILABLE: &[i64] = &[
    -1, 1, 2711, 2712, 2713, 2714, 2715, 6000, 6001, 6002, 6003, 6004, 6100,
];

/// The answers of one switch: the HTTP status and the contents of the envelope.
type Answers = BTreeMap<Area, (u64, Value)>;

/// The captured answers of all switches, and those of the fake one.
async fn captures() -> BTreeMap<String, Answers> {
    let directory = std::env::var_os("SWITCH_ANSWERS").map_or_else(
        || {
            PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../data/switch-answers"
            ))
        },
        PathBuf::from,
    );
    let mut captures = BTreeMap::new();
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        let answers: Answers = Area::ALL
            .iter()
            .filter_map(|&area| {
                let path = entry.path().join(format!("{area}.json"));
                let captured: Value =
                    serde_json::from_str(&std::fs::read_to_string(path).ok()?).unwrap();
                let contents = captured["answer"]["restful_res"].clone();
                Some((area, (captured["status"].as_u64().unwrap(), contents)))
            })
            .collect();
        if !answers.is_empty() {
            captures.insert(entry.file_name().to_string_lossy().into_owned(), answers);
        }
    }
    if captures.is_empty() {
        eprintln!("There are no captured answers, so there is only the fake switch to test.");
    }
    let mut fake = FakeSwitch::start().await.reader();
    let mut answers = Answers::new();
    for &area in Area::ALL {
        let (status, mut answer) = fake.capture(area).await.unwrap();
        answers.insert(area, (status.into(), answer["restful_res"].take()));
    }
    captures.insert("the fake".to_owned(), answers);
    captures
}

/// The value of an area, under the name that the library looks for.
fn value(answers: &Answers, area: Area) -> Option<&Value> {
    let (_, contents) = answers.get(&area)?;
    contents.get(area.key())
}

fn list<T>(answers: &Answers, area: Area, parse: impl Fn(&Value) -> Option<T>) -> Vec<T> {
    let entries = value(answers, area).and_then(Value::as_array).unwrap();
    let parsed: Vec<_> = entries.iter().filter_map(parse).collect();
    assert_eq!(parsed.len(), entries.len(), "{area}");
    parsed
}

#[tokio::test]
async fn answers_have_the_envelope() {
    for (switch, answers) in captures().await {
        for (area, (status, contents)) in &answers {
            let code = contents["errCode"].as_i64();
            // Whether refusals come with another status is one of the things to learn.
            println!("{switch} {area}: HTTP status {status}, code {code:?}");
            let code = code.unwrap_or_else(|| panic!("{switch} {area} has no code"));
            let known = code == 0 || UNAVAILABLE.contains(&code);
            assert!(known, "{switch} {area}: {code}");
            let there = value(&answers, *area).is_some();
            let names: Vec<_> = contents.as_object().unwrap().keys().collect();
            assert!(
                code != 0 || there,
                "{switch} {area}: there is no {}, but {names:?}",
                area.key()
            );
        }
    }
}

/// What has something to compare must not be empty in a snapshot.
#[tokio::test]
async fn no_settings_get_lost() {
    for (switch, answers) in captures().await {
        for area in Area::settings() {
            let Some(value) = value(&answers, area) else {
                continue;
            };
            let entries = value.as_array().map_or(1, Vec::len);
            let settings = AreaSettings::new(area, value);
            assert!(
                settings.values.len() >= entries,
                "{switch} {area}: {entries} entries, and {:?}",
                settings.values
            );
        }
    }
}

fn assert_hidden(switch: &str, value: &Value) {
    match value {
        Value::Object(object) => {
            for (name, value) in object {
                let shown = value
                    .as_str()
                    .is_some_and(|text| !text.is_empty() && text != HIDDEN);
                assert!(!(is_secret(name) && shown), "{switch} {name}");
                assert_hidden(switch, value);
            }
        }
        Value::Array(entries) => entries
            .iter()
            .for_each(|value| assert_hidden(switch, value)),
        _ => {}
    }
}

#[tokio::test]
async fn secrets_are_not_captured() {
    for (switch, answers) in captures().await {
        for (_, contents) in answers.values() {
            assert_hidden(&switch, contents);
        }
    }
}

#[tokio::test]
async fn the_status_is_understood() {
    for (switch, answers) in captures().await {
        let system = SystemInfo::parse(value(&answers, Area::Status).unwrap());
        assert_eq!(system.model.as_deref(), Some("TEG-3102WS"), "{switch}");
        assert!(system.mac.is_some(), "{switch}");
        assert!(system.uptime_s.is_some(), "{switch}");
        let fiber = [PortId::Physical(9), PortId::Physical(10)];
        assert_eq!(system.fiber_ports(), fiber, "{switch}");
        let load = Load::parse(value(&answers, Area::Load).unwrap());
        assert!(load.cpu_idle_percent.is_some(), "{switch}");
        assert!(load.memory_kb.is_some(), "{switch}");
        for entry in list(&answers, Area::LogRam, LogEntry::parse) {
            assert!(entry.message.is_some(), "{switch} {entry:?}");
            assert!(entry.unix_time.is_some(), "{switch} {entry:?}");
        }
    }
}

/// Setting the clock relies on these.
#[tokio::test]
async fn the_clock_is_understood() {
    for (switch, answers) in captures().await {
        let time = value(&answers, Area::Time).unwrap();
        let clock = time["manualTime"].as_str().and_then(parse_time);
        assert!(clock.is_some(), "{switch}");
        assert!(time["sntpEnable"].is_boolean(), "{switch}");
        assert!(time["sntpTimeZone"].is_string(), "{switch}");
        assert!(time["timezone_state"].is_u64(), "{switch}");
        assert!(time["timezone_idx"].is_u64(), "{switch}");
        let settings = AreaSettings::new(Area::Time, time);
        let names: Vec<_> = settings.values.keys().map(|key| &key.name).collect();
        assert!(
            names.len() > 4 && !names.iter().any(|name| *name == "manualTime"),
            "{switch}: {names:?}"
        );
    }
}

#[tokio::test]
async fn the_ports_are_understood() {
    for (switch, answers) in captures().await {
        let ports = list(&answers, Area::Ports, PortStatus::parse);
        assert!(ports.len() >= 10, "{switch}");
        for port in &ports {
            assert!(port.enabled.is_some(), "{switch} {port:?}");
            // A link of an unknown speed has none.
            let understood = port.up == Some(false) || port.mbps.is_some();
            assert!(understood, "{switch} {port:?}");
        }
        for counters in list(&answers, Area::Counters, Counters::parse) {
            let missing = counters.values().iter().any(Option::is_none);
            assert!(!missing, "{switch} {counters:?}");
        }
        let macs = MacEntry::parse_all(value(&answers, Area::Mac).unwrap());
        assert!(!macs.is_empty(), "{switch}");
        for entry in &macs {
            let understood = entry.mac.is_some() && entry.port.is_some();
            assert!(understood, "{switch} {entry:?}");
        }
        let loops = LoopState::parse_all(value(&answers, Area::Loops).unwrap());
        assert!(!loops.is_empty(), "{switch}");
        assert!(loops.iter().all(|state| state.state.is_some()), "{switch}");
    }
}

#[tokio::test]
async fn spanning_tree_is_understood() {
    for (switch, answers) in captures().await {
        let tree = SpanningTree::parse(value(&answers, Area::Stp).unwrap());
        assert!(tree.enabled.is_some(), "{switch}");
        assert!(tree.priority.is_some(), "{switch}");
        assert!(tree.root.mac.is_some(), "{switch}");
        assert!(tree.root.cost.is_some(), "{switch}");
        let area = match answers[&Area::Rstp].1["errCode"].as_i64() {
            Some(0) => Area::Rstp,
            _ => Area::Cist,
        };
        for port in list(&answers, area, StpPort::parse) {
            let understood = port.role.is_some() && port.state.is_some();
            assert!(understood, "{switch} {port:?}");
            assert!(port.cost_configured.is_some(), "{switch} {port:?}");
            assert!(port.edge_configured.is_some(), "{switch} {port:?}");
        }
    }
}

/// Whatever can be changed has to be there, with a value that could be put back.
#[tokio::test]
async fn settings_can_be_put_back() {
    let mut wrong = Vec::new();
    for (switch, answers) in captures().await {
        for &area in Area::ALL.iter().filter(|area| area.usage() == Use::Set) {
            if answers[&area].1["errCode"] != 0 {
                continue;
            }
            let settings = AreaSettings::new(area, value(&answers, area).unwrap());
            let ports = settings.ports();
            assert_eq!(ports.is_empty(), !area.has_ports(), "{switch} {area}");
            let places = if ports.is_empty() {
                vec![None]
            } else {
                ports.into_iter().map(Some).collect()
            };
            for (place, field) in places
                .iter()
                .flat_map(|place| area.fields().iter().map(move |field| (*place, field)))
            {
                let name = field.name;
                let Some(found) = settings.get(place, name) else {
                    wrong.push(format!("{switch} {area} {place:?} has no {name}"));
                    continue;
                };
                let text = match found {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                // Some things can be turned off only.
                if field.kind.parse(&text).is_err() && text != "true" {
                    wrong.push(format!("{switch} {area} {place:?} {name}: {found}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
