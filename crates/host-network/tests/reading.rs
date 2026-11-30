//! The commands that only read, and what becomes of their output. The kernel is the real one, so these tests
//! only look at its loopback adapter, and at what is there on every computer.

mod support;

use std::fs::OpenOptions;
use std::process::{Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use support::rig::Rig;
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};

/// Longer than anything here takes, also on a busy computer.
const LONGEST: Duration = Duration::from_secs(60);

fn now() -> f64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap().as_secs_f64()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

fn stderr(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

/// The columns are as wide as they need to be on this computer.
fn squeezed(text: &str) -> String {
    let words: Vec<_> = text.split_whitespace().collect();
    words.join(" ")
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("{error}: {text}"))
}

/// Starts a command whose output is read line by line.
fn start(mut command: Command) -> (Child, Lines<BufReader<ChildStdout>>) {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    (child, lines)
}

/// Starts a command whose output nobody ever reads.
fn start_unread(mut command: Command) -> Child {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    command.stdout(writer).stderr(Stdio::piped());
    command.spawn().unwrap()
}

async fn end_of(child: Child) -> Output {
    let output = tokio::time::timeout(LONGEST, child.wait_with_output());
    output.await.expect("it has to end").unwrap()
}

/// `None` if this user may not ping.
async fn run_ping(rig: &Rig, arguments: &[&str]) -> Option<Output> {
    let output = rig.run(arguments).await;
    if !output.status.success() {
        eprintln!("skipped: {}", stderr(&output));
        return None;
    }
    Some(output)
}

#[tokio::test]
async fn every_command_prints_one_document() {
    let rig = Rig::new().await;
    for (arguments, wanted, keys) in [
        (
            &["status"][..],
            0,
            &[
                "adapters",
                "default_routes",
                "paths",
                "rules",
                "unread",
                "wifi",
            ][..],
        ),
        (
            &["show", "lo"],
            0,
            &["adapter", "dns", "routes", "settings", "unread"],
        ),
        (&["counters", "lo"], 0, &["rx_packets", "tx_bytes"]),
        (&["routes"], 0, &["routes", "rules"]),
        (&["routes", "--all"], 0, &["routes", "rules"]),
        (&["path", "127.0.0.1"], 0, &["reachable"]),
        (&["wifi", "status"], 0, &["adapters", "unread"]),
        (&["profiles", "show", "wlan0"], 0, &["id", "settings"]),
    ] {
        let output = rig.run(&[arguments, &["--json"]].concat()).await;
        assert_eq!(code(&output), wanted, "{arguments:?}: {}", stderr(&output));
        let document = json(stdout(&output));
        for key in keys {
            assert!(
                document.get(key).is_some(),
                "{arguments:?}: {key}: {document}"
            );
        }
        // All of them also have a form for people.
        let output = rig.run(arguments).await;
        assert_eq!(code(&output), wanted, "{arguments:?}: {}", stderr(&output));
        assert!(!stdout(&output).starts_with('{'), "{arguments:?}");
    }
    for arguments in [&["neighbors"][..], &["profiles", "list"], &["properties"]] {
        let output = rig.run(&[arguments, &["--json"]].concat()).await;
        assert!(json(stdout(&output)).is_array(), "{arguments:?}");
    }
    // The fake only is NetworkManager.
    for arguments in [&["dns"][..], &["lookup", "localhost"]] {
        let output = rig.run(&[arguments, &["--json"]].concat()).await;
        assert_eq!((code(&output), stdout(&output)), (1, ""), "{arguments:?}");
    }
}

#[tokio::test]
async fn status_has_what_decides_where_packets_go() {
    let rig = Rig::new().await;
    let shown = rig.good(&["status"]).await;
    for part in [
        "adapter",
        "Internet: ",
        "IPv4 to the Internet: ",
        "IPv6 to the Internet: ",
    ] {
        assert!(shown.contains(part), "{shown}");
    }
    let (_, status) = rig.json(&["status"]).await;
    assert_eq!(status["paths"].as_object().unwrap().len(), 3);
    let shown = rig.good(&["routes", "--all"]).await;
    assert!(
        shown.contains("127.0.0.1/32 through lo, source 127.0.0.1"),
        "{shown}"
    );
    assert!(
        shown.contains("rule 0: all IPv4 packets: table 255"),
        "{shown}"
    );
}

#[tokio::test]
async fn problems_have_an_exit_code_of_their_own() {
    let rig = Rig::new().await;
    let output = rig.run(&["health"]).await;
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    let shown = squeezed(stdout(&output));
    let problem = "PROBLEM eth-main there is no adapter aaeth1. Is it plugged in?";
    assert!(shown.contains(problem), "{shown}");
    let output = rig.run(&["health", "--json"]).await;
    assert_eq!(code(&output), 3);
    let findings = json(stdout(&output));
    let wanted =
        |finding: &Value| finding["area"] == "eth-main" && finding["severity"] == "problem";
    assert!(
        findings.as_array().unwrap().iter().any(wanted),
        "{findings}"
    );
    // Not those of a wrong command line, and of a failure.
    assert_eq!(code(&rig.run(&["health", "--bogus"]).await), 2);
    std::fs::remove_file(rig.file("network.json")).unwrap();
    assert_eq!(code(&rig.run(&["health"]).await), 1);
}

#[tokio::test]
async fn devices_are_asked_whether_they_are_there() {
    let rig = Rig::with_loopback().await;
    let layout = r#"{
        "primary": { "eth-main": { "interface": "lo", "ip": "127.0.0.1", "prefix": 8 } },
        "switch": { "ip": "127.0.0.4" }
    }"#;
    std::fs::write(rig.file("network.json"), layout).unwrap();
    let output = rig.run(&["health", "--all"]).await;
    let shown = squeezed(stdout(&output));
    let wanted = "good eth-main the switch answers through it";
    assert!(shown.contains(wanted), "{shown}");
}

#[tokio::test]
async fn exit_codes_are_explained() {
    let rig = Rig::new().await;
    for (arguments, wanted) in [
        (&["--help"][..], "2 is a wrong command line"),
        (&["health", "--help"], "3 if there is one"),
        (&["path", "--help"], "1 if there is no way"),
        (&["ping", "--help"], "1 if there was none"),
        (&["wifi", "status", "--help"], "1 if it is not known"),
        (&["apply", "--help"], "was undone"),
        (&["set", "--help"], "was undone"),
        (&["use", "--help"], "was undone"),
        (&["disconnect", "--help"], "was undone"),
        (&["wifi", "use", "--help"], "was undone"),
        (&["profiles", "restore", "--help"], "was undone"),
    ] {
        let help = rig.good(arguments).await;
        assert!(help.contains(wanted), "{arguments:?}: {help}");
    }
}

#[tokio::test]
async fn a_missing_configuration_file_is_mentioned() {
    let rig = Rig::new().await;
    let mut command = Command::new(env!("CARGO_BIN_EXE_host-network"));
    command
        .arg("status")
        .current_dir(rig.directory.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus");
    let output = command.output().await.unwrap();
    assert_eq!(code(&output), 0);
    let note = "There is no data/network.json, so that roles and devices are not known.";
    assert!(stderr(&output).contains(note), "{}", stderr(&output));
}

#[tokio::test]
async fn what_could_not_be_read_is_said() {
    let rig = Rig::new().await;
    for arguments in [&["status"][..], &["show", "lo"], &["wifi", "status"]] {
        let run = async |more: &[&str]| {
            let mut command = rig.command(&[arguments, more].concat());
            command.env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus");
            command.output().await.unwrap()
        };
        let output = run(&[]).await;
        assert_eq!(code(&output), 0, "{arguments:?}: {}", stderr(&output));
        let said = stderr(&output);
        assert!(
            said.contains("Not read: NetworkManager: "),
            "{arguments:?}: {said}"
        );
        let document = json(stdout(&run(&["--json"]).await));
        let unread = document["unread"].as_array().unwrap();
        assert!(unread.len() >= 2, "{arguments:?}: {document}");
    }
}

#[tokio::test]
async fn profiles_of_other_users_are_counted() {
    let rig = Rig::new().await;
    rig.fake.state().named("home").unreadable = true;
    let output = rig.run(&["status"]).await;
    let note = "Not read: 1 profiles, as this user may not read them.";
    assert!(stderr(&output).contains(note), "{}", stderr(&output));
    let (_, status) = rig.json(&["status"]).await;
    assert_eq!(status["unreadable_profiles"], 1);
    let shown = squeezed(stdout(&rig.run(&["health"]).await));
    let notice = "NOTICE tool this user may not read 1 of the profiles";
    assert!(shown.contains(notice), "{shown}");
}

#[tokio::test]
async fn commands_end_when_their_reader_is_gone() {
    let rig = Rig::new().await;
    for arguments in [
        &["status"][..],
        &["health"],
        &["routes", "--all", "--json"],
        &["profiles", "list"],
        &["properties"],
        &["counters", "lo"],
        // These would go on for hours.
        &["counters", "lo", "--every", "1"],
        &["ping", "127.0.0.1", "--every", "10", "--verbose"],
    ] {
        let output = end_of(start_unread(rig.command(arguments))).await;
        if arguments[0] == "ping" && !output.status.success() {
            eprintln!("skipped: {}", stderr(&output));
            continue;
        }
        assert_eq!(code(&output), 0, "{arguments:?}: {}", stderr(&output));
        assert_eq!(stderr(&output), "", "{arguments:?}");
    }
}

#[tokio::test]
async fn commands_with_nothing_to_say_end_when_their_reader_is_gone() {
    let rig = Rig::new().await;
    let check = rig.listener.local_addr().unwrap().to_string();
    for arguments in [
        &["counters", "lo", "--every", "3600"][..],
        &["ping", "127.0.0.1", "--every", "3600000"],
    ] {
        let output = end_of(start_unread(rig.command(arguments))).await;
        if arguments[0] == "ping" && !output.status.success() {
            eprintln!("skipped: {}", stderr(&output));
            continue;
        }
        assert_eq!(code(&output), 0, "{arguments:?}: {}", stderr(&output));
    }
    // Like `watch | grep -m1 up`.
    let watch = ["watch", "--no-events", "--check", &check];
    let (child, mut lines) = start(rig.command(&watch));
    let line = lines.next_line().await.unwrap().unwrap();
    assert!(line.ends_with(": up"), "{line}");
    drop(lines);
    let output = end_of(child).await;
    assert_eq!(code(&output), 0, "{}", stderr(&output));
}

#[tokio::test]
async fn output_that_cannot_be_written_is_a_failure() {
    let rig = Rig::new().await;
    let full = || OpenOptions::new().write(true).open("/dev/full").unwrap();
    for arguments in [
        &["status"][..],
        &["status", "--json"],
        &["routes", "--all"],
        &["profiles", "list"],
        &["counters", "lo", "--every", "1"],
        &["ping", "127.0.0.1", "-n", "1"],
    ] {
        let mut command = rig.command(arguments);
        let child = command.stdout(full()).stderr(Stdio::piped()).spawn();
        let output = end_of(child.unwrap()).await;
        assert_eq!(code(&output), 1, "{arguments:?}");
        let said = stderr(&output);
        if arguments[0] == "ping" && !said.contains("cannot write") {
            eprintln!("skipped: {said}");
            continue;
        }
        assert!(said.contains("cannot write the output: No space"), "{said}");
    }
    // Changes are made nevertheless, as a guard has to go on.
    let mut command = rig.command(&["apply", "--no-guard"]);
    let output = command.stdout(full()).output().await.unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(rig.fake.active("aaeth2").as_deref(), Some("eth-spare"));
}

#[tokio::test]
async fn changes_are_made_without_a_reader() {
    let rig = Rig::new().await;
    for arguments in [
        &["apply", "--no-guard"][..],
        &["profiles", "save", &rig.file("saved.json")],
        &["disconnect", "aaeth1", "--no-guard", "--json"],
    ] {
        let output = end_of(start_unread(rig.command(arguments))).await;
        assert_eq!(code(&output), 0, "{arguments:?}: {}", stderr(&output));
    }
    assert_eq!(rig.fake.active("aaeth2").as_deref(), Some("eth-spare"));
    assert_eq!(rig.fake.active("aaeth1"), None);
    assert!(std::fs::exists(rig.file("saved.json")).unwrap());
}

#[tokio::test]
async fn pings_have_the_times_of_sending() {
    let rig = Rig::new().await;
    let before = now();
    let ping = ["ping", "127.0.0.1", "-n", "3", "--every", "10", "--verbose"];
    let Some(output) = run_ping(&rig, &[&ping[..], &["--json"]].concat()).await else {
        return;
    };
    let lines: Vec<_> = stdout(&output).lines().map(json).collect();
    let times: Vec<_> = lines
        .iter()
        .map(|line| line["unix_time"].as_f64().unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    assert!(times.is_sorted() && times[0] >= before && times[3] <= now());
    let summary = &lines[3]["summary"];
    assert_eq!(summary["started_unix_time"], lines[0]["unix_time"]);
    let Some(output) = run_ping(&rig, &ping).await else {
        return;
    };
    let shown = stdout(&output);
    let date = shown.get(..2).unwrap();
    let dated = |line: &str| line.starts_with(date) && line.get(23..24) == Some("Z");
    assert!(shown.lines().take(3).all(dated), "{shown}");
    assert!(shown.contains("duplicates 0, since 2"), "{shown}");
}

#[tokio::test]
async fn watched_things_have_times() {
    let rig = Rig::new().await;
    let check = rig.listener.local_addr().unwrap().to_string();
    let before = now();
    let watch = ["watch", "--no-events", "--check", &check, "--json"];
    let (_child, mut lines) = start(rig.command(&watch));
    let line = json(&lines.next_line().await.unwrap().unwrap());
    assert_eq!(line["check"], check.as_str());
    assert_eq!(
        (&line["up"], &line["lasted_seconds"]),
        (&true.into(), &Value::Null)
    );
    let time = line["unix_time"].as_f64().unwrap();
    assert!(time >= before && time <= now(), "{line}");

    let (_child, mut lines) = start(rig.command(&["counters", "lo", "--every", "1", "--json"]));
    let line = json(&lines.next_line().await.unwrap().unwrap());
    assert_eq!(line["event"], "counted");
    assert!(line["elapsed_seconds"].as_f64().unwrap() >= 1.0, "{line}");
    assert!(
        line["unix_time"].as_f64().unwrap() >= before + 1.0,
        "{line}"
    );
    assert!(
        line["changes"].is_object() && line["lower"].is_object(),
        "{line}"
    );
}
