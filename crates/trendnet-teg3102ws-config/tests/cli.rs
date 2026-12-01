//! The command-line tool against fake switches.
//!
//! The tool runs in a directory of its own, with its own configuration and memory, so that no test can find the
//! real ones. `--fake` makes it refuse addresses that are not this computer's.

mod support;

use std::path::PathBuf;
use std::process::{Output, Stdio};

use serde_json::{Value, json};
use support::{
    CHECK_CODE, COMMUNITY, FakeSwitch, OTHER_SWITCH_MAC, PASSWORD, SERIAL, State, USER, YEAR_2000,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;

struct Tool {
    fake: FakeSwitch,
    second: FakeSwitch,
    /// Stands for the home network's router.
    router: Option<TcpListener>,
    dir: tempfile::TempDir,
}

impl Tool {
    async fn new() -> Self {
        let (fake, second) = (FakeSwitch::start().await, FakeSwitch::start().await);
        second.state().mac = OTHER_SWITCH_MAC.to_owned();
        let router = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let switch =
            |fake: &FakeSwitch| json!({"ip": fake.host(), "username": USER, "password": PASSWORD});
        let config = json!({
            "primary": {
                "eth-main": {"interface": "lo", "ip": "127.0.0.1", "prefix": 8},
                "eth-switch2": {"interface": "lo", "ip": "127.0.0.1", "prefix": 8},
            },
            "switch": switch(&fake),
            "switch2": switch(&second),
            "router": {"ip": router.local_addr().unwrap().to_string()},
            "wifi": {"password": "made-up-wifi"},
        });
        std::fs::write(dir.path().join("network.json"), config.to_string()).unwrap();
        Self {
            fake,
            second,
            router: Some(router),
            dir,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_trendnet-teg3102ws-config"));
        command
            .arg("--fake")
            .arg("--config")
            .arg(self.path("network.json"))
            .args(args)
            .current_dir(self.dir.path())
            .env("XDG_STATE_HOME", self.path("state"))
            .env("HOME", self.path("home"))
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    async fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().await.unwrap()
    }

    /// Runs a command that has to succeed. Returns its output.
    async fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that has to fail. Returns everything that it says.
    async fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap() + &String::from_utf8(output.stderr).unwrap()
    }

    async fn runs_with(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // The command may end without reading.
        let _ = stdin.write_all(input.as_bytes()).await;
        drop(stdin);
        child.wait_with_output().await.unwrap()
    }
}

fn untouched(state: &State) -> bool {
    state.running == state.saved && state.changes().is_empty()
}

const READING: &[&[&str]] = &[
    &["status"],
    &["status", "-s", "switch", "-s", "switch2"],
    &["system"],
    &["ports"],
    &["counters"],
    &["counters", "--every", "1"],
    &["mac-table"],
    &["mac-table", "--port", "1-2"],
    &["stp"],
    &["loops"],
    &["sfp"],
    &["igmp"],
    &["lldp"],
    &["logs"],
    &["logs", "--flash", "--last", "1"],
    &["clock"],
    &["clock", "show"],
    &["monitor", "--count", "1"],
    &["areas"],
    &["show", "status"],
    &["show", "snmp"],
    &["settings", "get", "stp"],
    &["settings", "get", "rstp.1-2"],
    &["settings", "save", "read.json"],
    &["settings", "diff", "read.json"],
    &["settings", "diff", "read.json", "read.json"],
    &["unfinished", "show"],
    &["flash", "status"],
    &["password", "check"],
    &["ping", "192.0.2.9"],
    &["trace", "192.0.2.9"],
    &["capture", "answers"],
];

/// What these do without `--yes`.
const CHANGING: &[&[&str]] = &[
    &["set", "system", "systemContact=x"],
    &["set", "ports.1", "description=x"],
    &["set", "stp", "priority=8192"],
    &["set", "rstp.1-2", "pathCost=2"],
    &["eee", "off", "1-8"],
    &["settings", "restore", "before.json"],
    &["flash", "save"],
    &["flash", "save", "--compare"],
    &["flash", "backup", "flash.bin"],
    &["cable-test", "3"],
    &["cable-test", "3", "--yes"],
    &["cable-test", "3", "--i-know"],
    &["clear-counters"],
    &["clear-counters", "1-2"],
    &["restart"],
    &["password", "change"],
    &["address", "set", "127.0.0.2/8"],
    &["clock", "set"],
];

/// The test for what once went wrong: a command that was only meant to be tried out changed the live switch.
#[tokio::test]
async fn nothing_is_changed_without_yes() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    // So that there is something to do.
    tool.fake
        .state()
        .set("/ports/eee", "3", "enable", json!(true));
    let saved = tool.fake.state().running.clone();
    for args in CHANGING {
        for json in [&[][..], &["--json"]] {
            let said = tool.fails(&[args, json].concat()).await;
            assert!(said.contains("--yes"), "{args:?}: {said}");
            assert!(said.contains("switch"), "{args:?}: {said}");
        }
        let state = tool.fake.state();
        assert!(
            state.changes().is_empty(),
            "{args:?}: {:?}",
            state.change_lines()
        );
        assert_eq!(state.running, saved);
    }
    for args in &CHANGING[..6] {
        let said = tool.ok(&[args, &["--dry-run"][..]].concat()).await;
        assert!(!said.is_empty());
        tool.ok(&[args, &["--dry-run", "--json"][..]].concat())
            .await;
    }
    for args in [
        &["address", "set", "127.0.0.2/8", "--dry-run"][..],
        &["clock", "set", "--dry-run"],
        &["clock", "set", "--dry-run", "--json"],
    ] {
        tool.ok(args).await;
    }
    for args in READING {
        tool.ok(args).await;
    }
    let state = tool.fake.state();
    assert!(state.changes().is_empty(), "{:?}", state.change_lines());
    assert_eq!((state.saves, state.erased), (0, false));
}

#[tokio::test]
async fn every_output_is_free_of_secrets() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    let mut outputs = Vec::new();
    for args in READING.iter().chain(CHANGING) {
        // This one waits.
        if args.contains(&"--every") {
            continue;
        }
        for json in [&[][..], &["--json"]] {
            let _ = std::fs::remove_file(tool.path("read.json"));
            if args.contains(&"diff") {
                tool.ok(&["settings", "save", "read.json"]).await;
            }
            let output = tool.run(&[args, json].concat()).await;
            outputs.push(format!("{args:?}: {output:?}"));
        }
    }
    tool.fake
        .state()
        .refuses
        .insert("/system/settings".to_owned(), 6);
    let output = tool
        .run(&["set", "system", "systemContact=x", "--yes"])
        .await;
    outputs.push(format!("{output:?}"));
    for file in [
        "before.json",
        "answers/switch/status.json",
        "answers/switch/snmp.json",
    ] {
        outputs.push(std::fs::read_to_string(tool.path(file)).unwrap());
    }
    for text in outputs {
        for secret in [PASSWORD, "made-up-token", SERIAL, CHECK_CODE, COMMUNITY] {
            assert!(!text.contains(secret), "{secret}: {text}");
        }
        // Nor can a neighbor control the terminal.
        assert!(
            !text.contains("\\x1b[2J") && !text.contains('\u{1b}'),
            "{text}"
        );
    }
}

#[tokio::test]
async fn every_command_can_print_json() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    for args in READING {
        if args.contains(&"diff") {
            continue;
        }
        let text = tool.ok(&[&["--json"], *args].concat()).await;
        let json = serde_json::from_str::<Value>(&text);
        assert!(json.is_ok(), "{args:?}: {text}");
    }
    for args in [
        &["settings", "diff", "before.json"][..],
        &["set", "system", "systemContact=x", "--yes"],
        &["set", "system", "systemContact=x", "--yes"],
        &["settings", "restore", "before.json", "--yes"],
        &["flash", "save", "--yes"],
        &["flash", "backup", "flash.bin", "--yes"],
        &["cable-test", "3", "--yes", "--i-know"],
        &["clear-counters", "1", "--yes"],
        &["clock", "set", "--yes"],
        &["clock", "set", "--yes"],
        &["restart", "--yes"],
        &["capture", "answers", "-s", "switch", "-s", "switch2"],
        &["status", "-s", "switch", "-s", "switch2"],
        &["health", "-s", "switch", "-s", "switch2"],
    ] {
        let text = tool.ok(&[&["--json"], args].concat()).await;
        let json = serde_json::from_str::<Value>(&text);
        assert!(json.is_ok(), "{args:?}: {text}");
    }
    let neighbors: Value = serde_json::from_str(&tool.ok(&["--json", "lldp"]).await).unwrap();
    assert_eq!(neighbors[0]["name"], "\u{1b}[2Jother");
}

#[tokio::test]
async fn each_switch_gets_its_own_changes() {
    let tool = Tool::new().await;
    let said = tool
        .ok(&["-s", "switch2", "set", "system", "systemContact=x", "--yes"])
        .await;
    assert!(said.contains("switch2 (fake-switch)"), "{said}");
    assert!(said.contains(OTHER_SWITCH_MAC), "{said}");
    assert!(said.contains("not saved to flash"), "{said}");
    assert!(untouched(&tool.fake.state()));
    assert_eq!(tool.second.state().changes().len(), 1);
    // One at a time.
    let error = tool
        .fails(&[
            "-s",
            "switch",
            "-s",
            "switch2",
            "set",
            "system",
            "systemContact=y",
            "--yes",
        ])
        .await;
    assert!(error.contains("one switch"), "{error}");
    // The addresses were swapped, or both switches are at the factory's.
    tool.ok(&["status", "-s", "switch"]).await;
    let mac = tool.fake.state().mac.clone();
    tool.fake.state().mac = OTHER_SWITCH_MAC.to_owned();
    let error = tool
        .fails(&["set", "system", "systemContact=y", "--yes"])
        .await;
    assert!(
        error.contains("another switch") && error.contains(&mac),
        "{error}"
    );
    assert!(untouched(&tool.fake.state()));
    let output = tool.run(&["health"]).await;
    assert_eq!(output.status.code(), Some(3));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("another switch")
    );
}

/// With an alias that has the first one, the second one would be the only one that counts.
#[tokio::test]
async fn a_switch_is_chosen_in_one_place() {
    let tool = Tool::new().await;
    let output = tool
        .run(&[
            "-s",
            "switch2",
            "set",
            "system",
            "systemContact=x",
            "--yes",
            "-s",
            "switch",
        ])
        .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("--switch-key")
    );
    for fake in [&tool.fake, &tool.second] {
        assert!(fake.state().received.is_empty());
    }
}

/// Two switches look the same from here. What was done to which one has to be clear.
#[tokio::test]
async fn every_result_names_the_switch() {
    let tool = Tool::new().await;
    for args in [
        &["set", "system", "systemContact=x", "--yes"][..],
        &["set", "igmp", "enable=on", "--yes", "--hold", "0"],
        &["flash", "save", "--yes"],
        &["flash", "backup", "FILE", "--yes"],
        &["flash", "status"],
        &["unfinished", "show"],
        &["cable-test", "3", "--yes", "--i-know"],
        &["clear-counters", "1", "--yes"],
        &["clock", "set", "--yes"],
        &["restart", "--yes"],
    ] {
        for json in [&[][..], &["--json"]] {
            let file = format!("flash{}.bin", json.len());
            let args: Vec<_> = args
                .iter()
                .map(|arg| if *arg == "FILE" { &file } else { *arg })
                .collect();
            let said = tool
                .ok(&[&["-s", "switch2"][..], &args[..], json].concat())
                .await;
            assert!(said.contains("switch2"), "{args:?}: {said}");
            assert!(said.contains(OTHER_SWITCH_MAC), "{args:?}: {said}");
        }
        // So that there is something to change again.
        tool.second
            .state()
            .set("/system/settings", "", "systemContact", json!("y"));
        tool.second.state().set("/igmp", "", "enable", json!(false));
        tool.second.state().set_clock(YEAR_2000);
    }
    let output = tool
        .runs_with(&["-s", "switch2", "password", "change", "--yes"], "short")
        .await;
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("switch2"), "{said}");
    // Failures as well.
    let tool = Tool::new().await;
    tool.second.state().refuses.extend([
        ("/system/settings".to_owned(), 6),
        ("/system/save".to_owned(), 2201),
        ("/system/settings/time".to_owned(), 1823),
    ]);
    tool.second.state().stays_down.insert("2".to_owned());
    for args in [
        &["set", "system", "systemContact=x", "--yes"][..],
        &["set", "eee.2", "enable=on", "--yes", "--grace", "0"],
        &["flash", "save", "--yes"],
        &["clock", "set", "--yes"],
        &["set", "stp", "enable=off", "--yes"],
    ] {
        let said = tool.fails(&[&["-s", "switch2"][..], args].concat()).await;
        assert!(said.contains("switch2"), "{args:?}: {said}");
        let json = tool
            .run(&[&["-s", "switch2", "--json"][..], args].concat())
            .await;
        let said = format!("{json:?}");
        assert!(said.contains("switch2"), "{args:?}: {said}");
    }
    assert!(untouched(&tool.fake.state()));
}

/// The state after a factory reset, or after somebody played with spanning tree.
#[tokio::test]
async fn areas_that_are_not_there_are_not_skipped_without_a_word() {
    for (name, value) in [("enable", json!(false)), ("protocol", json!("mstp"))] {
        let tool = Tool::new().await;
        tool.ok(&["settings", "save", "before.json"]).await;
        {
            let mut state = tool.fake.state();
            state.set("/stp", "", name, value);
            for port in ["1", "2"] {
                state.set("/stp/rstp", port, "pathCost", json!(20000));
                state.set("/stp/rstp", port, "edgePortConf", json!("No"));
            }
        }
        let said = tool.fails(&["settings", "diff", "before.json"]).await;
        assert!(said.contains(&format!("stp.{name}")), "{said}");
        assert!(said.contains("NOT COMPARED: rstp"), "{said}");
        let said = tool
            .fails(&["settings", "restore", "before.json", "--dry-run"])
            .await;
        assert!(said.contains("NOT COMPARED: rstp"), "{said}");
        let said = tool
            .fails(&["settings", "restore", "before.json", "--json"])
            .await;
        assert!(said.contains("not_compared"), "{said}");
        assert!(tool.fake.state().changes().is_empty());

        // They are there again once spanning tree is what it was.
        let args = ["settings", "restore", "before.json", "--yes", "--hold", "0"];
        let output = tool.run(&args).await;
        assert!(output.status.success(), "{output:?}");
        let said = String::from_utf8(output.stdout).unwrap();
        assert!(said.contains("rstp.2.pathCost: 20000 -> 1"), "{said}");
        {
            let state = tool.fake.state();
            assert_eq!(state.running, state.saved, "{name}");
        }
        let said = tool.ok(&["settings", "diff", "before.json"]).await;
        assert_eq!(said, "No differences.\n");
    }
}

#[tokio::test]
async fn areas_that_stay_away_make_a_restore_fail() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    tool.fake
        .state()
        .set("/system/settings", "", "systemContact", json!("x"));
    tool.fake.state().odd_names.insert("/lldp".to_owned());
    let args = ["settings", "restore", "before.json", "--yes"];
    let said = tool.fails(&args).await;
    assert!(said.contains("lldp: not restored"), "{said}");
    // The rest is.
    let contact = tool
        .fake
        .state()
        .get("/system/settings", "", "systemContact");
    assert_eq!(contact, "Default Contact");
    // Unless it is not asked for.
    let args = [
        "settings",
        "restore",
        "before.json",
        "--yes",
        "--area",
        "system",
    ];
    tool.ok(&args).await;
    // A file that does not have everything says so.
    let said = tool.fails(&["settings", "save", "less.json"]).await;
    assert!(said.contains("COULD NOT READ lldp"), "{said}");
    assert!(tool.path("less.json").exists());
}

#[tokio::test]
async fn settings_are_stored_compared_and_restored() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    // Never overwritten.
    tool.fails(&["settings", "save", "before.json"]).await;
    tool.ok(&["set", "system", "systemContact=x", "--yes"])
        .await;
    tool.ok(&["set", "lldp", "enable=on", "--yes"]).await;
    tool.ok(&["set", "cli", "sshEnable=on", "--yes"]).await;
    let diff = tool.ok(&["settings", "diff", "before.json"]).await;
    assert!(diff.contains("lldp.enable: false -> true"), "{diff}");
    tool.ok(&["settings", "save", "after.json"]).await;
    let offline = tool
        .ok(&["settings", "diff", "before.json", "after.json"])
        .await;
    assert_eq!(offline, diff);

    let before = tool.fake.state().changes().len();
    let planned = tool
        .ok(&["settings", "restore", "before.json", "--dry-run"])
        .await;
    assert!(planned.contains("lldp.enable: true -> false"), "{planned}");
    assert_eq!(tool.fake.state().changes().len(), before);
    let args = [
        "settings",
        "restore",
        "before.json",
        "--area",
        "lldp",
        "--yes",
    ];
    tool.ok(&args).await;
    assert_eq!(tool.fake.state().get("/lldp", "", "enable"), false);
    assert_eq!(
        tool.fake
            .state()
            .get("/system/settings", "", "systemContact"),
        "x"
    );
    let output = tool
        .run(&["settings", "restore", "before.json", "--yes"])
        .await;
    assert!(output.status.success(), "{output:?}");
    // A way in that somebody changed is left alone.
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("Skipping cli.sshEnable"), "{said}");
    tool.ok(&[
        "settings",
        "restore",
        "before.json",
        "--area",
        "cli",
        "--yes",
    ])
    .await;
    let diff = tool.ok(&["settings", "diff", "before.json"]).await;
    assert_eq!(diff, "No differences.\n");
    let said = tool.ok(&["settings", "restore", "before.json"]).await;
    assert!(said.contains("nothing to restore"), "{said}");
}

#[tokio::test]
async fn settings_of_another_switch_are_not_restored() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    let error = tool
        .fails(&[
            "-s",
            "switch2",
            "settings",
            "restore",
            "before.json",
            "--yes",
        ])
        .await;
    assert!(error.contains("another switch"), "{error}");
    std::fs::write(
        tool.path("other.json"),
        r#"{"areas": {"eee": {"1.enable": true}}}"#,
    )
    .unwrap();
    let error = tool
        .fails(&["settings", "restore", "other.json", "--yes"])
        .await;
    assert!(error.contains("does not say which switch"), "{error}");
    std::fs::write(tool.path("other.json"), "{}").unwrap();
    let error = tool
        .fails(&["settings", "restore", "other.json", "--yes"])
        .await;
    assert!(error.contains("does not have stored settings"), "{error}");
    assert!(untouched(&tool.fake.state()) && untouched(&tool.second.state()));
}

#[tokio::test]
async fn one_bad_area_does_not_keep_others_from_being_restored() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    {
        let mut state = tool.fake.state();
        state.set("/system/settings", "", "systemContact", json!("x"));
        state.set("/lldp", "", "enable", json!(true));
        state.set("/system/settings/dos", "", "enable", json!(true));
        state.refuses.insert("/system/settings".to_owned(), 6);
    }
    let args = ["settings", "restore", "before.json", "--yes", "--hold", "0"];
    let said = tool.fails(&args).await;
    assert!(said.contains("system: the switch refused"), "{said}");
    let state = tool.fake.state();
    assert_eq!(state.get("/lldp", "", "enable"), false);
    assert_eq!(state.get("/system/settings/dos", "", "enable"), false);
}

#[tokio::test]
async fn failed_changes_fail_the_command() {
    let tool = Tool::new().await;
    tool.fake.state().lies.insert("/system/settings".to_owned());
    let error = tool
        .fails(&["set", "system", "systemContact=x", "--yes"])
        .await;
    assert!(error.contains("did not keep the change"), "{error}");
    assert!(error.contains("settings are unchanged"), "{error}");
    for (args, text) in [
        (&["set", "system", "systemContact"][..], "NAME=VALUE"),
        (&["set", "nothing", "a=b", "--yes"], "not an area"),
        (&["set", "stp", "prio=1", "--yes"], "no setting \"prio\""),
        (&["set", "stp", "priority=1", "--yes"], "multiple of 4096"),
        (&["set", "stp", "enable=off", "--yes"], "--i-know"),
        (
            &["set", "ports.8", "enable=off", "--yes"],
            "--force-own-port",
        ),
        (
            &["set", "web", "httpEnable=off", "--yes"],
            "lock this tool out",
        ),
        (&["eee", "off", "9", "--yes"], "has no port 9"),
        (&["cable-test", "9", "--yes"], "for fiber"),
        (&["address", "set", "127.0.0.2", "--yes"], "of the form"),
        (
            &["address", "set", "192.0.2.9/24", "--yes"],
            "not be reachable",
        ),
        (&["-s", "switch9", "status"], "no object"),
        (&["--interface", "zz-missing0", "status"], "zz-missing0"),
    ] {
        let error = tool.fails(args).await;
        assert!(error.contains(text), "{args:?}: {error}");
    }
    assert_eq!(tool.fake.state().changes().len(), 1);
}

#[tokio::test]
async fn eee_is_turned_off_under_guard() {
    let tool = Tool::new().await;
    for port in ["2", "5"] {
        tool.fake
            .state()
            .set("/ports/eee", port, "enable", json!(true));
    }
    let args = ["eee", "off", "1-8", "--yes", "--hold", "0"];
    let output = tool.run(&args).await;
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("eee.2.enable: true -> false"), "{said}");
    let progress = String::from_utf8(output.stderr).unwrap();
    for text in [
        "up to 40 seconds",
        "waiting until port 2 is back",
        "watching switch, switch2, router, the ports of switch for 0 s",
    ] {
        assert!(progress.contains(text), "{text}: {progress}");
    }
    {
        let state = tool.fake.state();
        assert_eq!(state.changes().len(), 2);
        assert_eq!(state.get("/ports/eee", "5", "enable"), false);
        assert_eq!(state.saves, 0);
    }
    let said = tool.ok(&["eee", "off", "1-8", "--yes"]).await;
    assert!(said.contains("already"), "{said}");
}

#[tokio::test]
async fn changes_that_do_harm_are_undone() {
    let mut tool = Tool::new().await;
    let mut child = tool
        .command(&[
            "set",
            "igmp",
            "enable=on",
            "--yes",
            "--hold",
            "60",
            "--grace",
            "0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tool.fake
        .wait_until("/igmp", "", "enable", &json!(true))
        .await;
    tool.router.take();
    assert_eq!(child.wait().await.unwrap().code(), Some(1));
    let output = child.wait_with_output().await.unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("router does not work"), "{said}");
    assert!(said.contains("was undone"), "{said}");
    let state = tool.fake.state();
    assert_eq!(state.running, state.saved);
}

#[cfg(unix)]
async fn signal(child: &tokio::process::Child, name: &str) {
    let pid = child.id().unwrap().to_string();
    let sent = Command::new("kill")
        .args([name, &pid])
        .status()
        .await
        .unwrap();
    assert!(sent.success());
}

#[cfg(unix)]
#[tokio::test]
async fn guards_survive_the_end_of_their_terminal() {
    for name in ["-HUP", "-INT", "-TERM"] {
        let tool = Tool::new().await;
        let mut child = tool
            .command(&["set", "igmp", "enable=on", "--yes", "--hold", "600"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        tool.fake
            .wait_until("/igmp", "", "enable", &json!(true))
            .await;
        // Nobody reads the output any more.
        drop(child.stdout.take());
        drop(child.stderr.take());
        signal(&child, name).await;
        assert_eq!(child.wait().await.unwrap().code(), Some(1));
        let state = tool.fake.state();
        assert_eq!(state.running, state.saved, "{name}");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn guards_only_block_other_changes() {
    let tool = Tool::new().await;
    let mut child = tool
        .command(&["set", "igmp", "enable=on", "--yes", "--hold", "600"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    tool.fake
        .wait_until("/igmp", "", "enable", &json!(true))
        .await;
    tool.ok(&["status"]).await;
    tool.ok(&["settings", "get", "stp"]).await;
    for args in [
        &["flash", "save", "--yes"][..],
        &["restart", "--yes"],
        &["set", "system", "systemContact=x", "--yes"],
    ] {
        let error = tool.fails(args).await;
        assert!(error.contains("another run"), "{args:?}: {error}");
    }
    // The other switch is free.
    tool.ok(&["-s", "switch2", "set", "system", "systemContact=x", "--yes"])
        .await;
    signal(&child, "-TERM").await;
    child.wait().await.unwrap();
    let state = tool.fake.state();
    assert_eq!((state.saves, state.running == state.saved), (0, true));
}

/// SIGKILL cannot be caught, nor can a power cut of this computer.
#[cfg(unix)]
#[tokio::test]
async fn a_run_that_is_killed_is_noticed_and_undone() {
    let tool = Tool::new().await;
    let mut child = tool
        .command(&["set", "eee.5-6", "enable=on", "--yes", "--hold", "600"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    tool.fake
        .wait_until("/ports/eee", "5", "enable", &json!(true))
        .await;
    let said = tool.ok(&["unfinished", "show"]).await;
    assert!(said.contains("Another run is making"), "{said}");
    tool.fails(&["unfinished", "undo", "--yes"]).await;
    signal(&child, "-KILL").await;
    child.wait().await.unwrap();
    let made = tool.fake.state().changes().len();
    for args in [&["flash", "status"][..], &["unfinished", "show"]] {
        let said = tool.ok(args).await;
        assert!(said.contains("ENDED IN THE MIDDLE"), "{said}");
        assert!(said.contains("eee.5.enable: false -> true"), "{said}");
    }
    assert_eq!(tool.run(&["health"]).await.status.code(), Some(3));
    for args in [
        &["flash", "save", "--yes"][..],
        &["set", "system", "systemContact=x", "--yes"],
        &["eee", "off", "5", "--yes"],
    ] {
        let said = tool.fails(args).await;
        assert!(said.contains("earlier run ended"), "{args:?}: {said}");
    }
    for args in [
        &["unfinished", "undo"][..],
        &["unfinished", "accept"],
        &["restart"],
    ] {
        let said = tool.fails(args).await;
        assert!(said.contains("--yes"), "{args:?}: {said}");
        assert!(said.contains("eee.5.enable"), "{args:?}: {said}");
    }
    {
        let state = tool.fake.state();
        assert_eq!((state.saves, state.changes().len()), (0, made));
    }
    tool.ok(&["unfinished", "undo", "--yes", "--hold", "0"])
        .await;
    {
        let state = tool.fake.state();
        assert_eq!(state.running, state.saved);
    }
    let said = tool.ok(&["unfinished", "undo", "--yes"]).await;
    assert!(said.contains("No run was ended"), "{said}");
    let said = tool.ok(&["flash", "status"]).await;
    assert!(said.contains("changed nothing that is not saved"), "{said}");
    tool.ok(&["flash", "save", "--yes"]).await;
}

/// Another account, or another program with a state directory of its own.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn guards_also_block_changes_by_others() {
    let tool = Tool::new().await;
    let mut child = tool
        .command(&["set", "igmp", "enable=on", "--yes", "--hold", "600"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    tool.fake
        .wait_until("/igmp", "", "enable", &json!(true))
        .await;
    for args in [
        &["flash", "save", "--yes"][..],
        &["set", "system", "systemContact=x", "--yes"],
        &["restart", "--yes"],
    ] {
        let output = tool
            .command(args)
            .env("XDG_STATE_HOME", tool.path("another"))
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains("another run"), "{args:?}: {said}");
    }
    assert_eq!(tool.fake.state().saves, 0);
    signal(&child, "-TERM").await;
    child.wait().await.unwrap();
}

#[tokio::test]
async fn a_damaged_memory_is_told_and_not_ignored() {
    let tool = Tool::new().await;
    tool.ok(&["status"]).await;
    let memory = tool.path("state/trendnet-teg3102ws-config/switch.json");
    std::fs::write(&memory, "{").unwrap();
    tool.fake.state().mac = OTHER_SWITCH_MAC.to_owned();
    let said = tool
        .fails(&["set", "system", "systemContact=x", "--yes"])
        .await;
    assert!(said.contains("is damaged"), "{said}");
    assert!(untouched(&tool.fake.state()));
    // The switch can still be looked at.
    tool.ok(&["ports"]).await;
    let output = tool.run(&["health"]).await;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("is damaged"), "{said}");
    tool.ok(&["status", "--new-switch"]).await;
    tool.ok(&["set", "system", "systemContact=x", "--yes"])
        .await;
}

/// In less time, a link that was reset cannot be back.
#[tokio::test]
async fn watches_have_a_shortest_time() {
    let tool = Tool::new().await;
    for (name, seconds) in [("--hold", "5"), ("--grace", "0")] {
        // Not --fake, but nothing is asked.
        let output = Command::new(env!("CARGO_BIN_EXE_trendnet-teg3102ws-config"))
            .arg("--config")
            .arg(tool.path("network.json"))
            .args(["set", "igmp", "enable=on", "--yes", name, seconds])
            .env("XDG_STATE_HOME", tool.path("state"))
            .env("HOME", tool.path("home"))
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains(name) && said.contains("60"), "{said}");
    }
    assert!(tool.fake.state().received.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn restoring_stops_when_told_to() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    {
        let mut state = tool.fake.state();
        state.set("/system/settings", "", "systemContact", json!("x"));
        state.set("/igmp", "", "enable", json!(true));
        state.set("/system/settings/dos", "", "enable", json!(true));
    }
    let child = tool
        .command(&[
            "settings",
            "restore",
            "before.json",
            "--yes",
            "--hold",
            "600",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    tool.fake
        .wait_until("/igmp", "", "enable", &json!(false))
        .await;
    signal(&child, "-TERM").await;
    let output = child.wait_with_output().await.unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(said.contains("not restored: dos"), "{said}");
    let state = tool.fake.state();
    // The harmless one came first, and stays.
    assert_eq!(
        state.get("/system/settings", "", "systemContact"),
        "Default Contact"
    );
    assert_eq!(state.get("/igmp", "", "enable"), true);
    assert_eq!(state.get("/system/settings/dos", "", "enable"), true);
}

#[tokio::test]
async fn health_has_an_exit_code() {
    let tool = Tool::new().await;
    let said = tool.ok(&["health", "-s", "switch", "-s", "switch2"]).await;
    assert!(said.contains("NOTICE") && said.contains("clock"), "{said}");
    tool.fake
        .state()
        .set("/ports/eee", "3", "enable", json!(true));
    let output = tool.run(&["health"]).await;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(
        said.contains("PROBLEM") && said.contains("eee off"),
        "{said}"
    );
    let output = tool.run(&["health", "--json", "--all"]).await;
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json[0]["findings"][0]["severity"], "problem");
}

/// An adapter that is unplugged is likely just when somebody looks for a fault.
#[tokio::test]
async fn a_switch_that_is_away_does_not_hide_the_other_one() {
    let tool = Tool::new().await;
    tool.second.state().dead = true;
    let both = ["-s", "switch", "-s", "switch2"];
    let output = tool.run(&[&["health"][..], &both].concat()).await;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("clock"), "{said}");
    assert!(
        said.contains("switch2:\nPROBLEM") && said.contains("cannot reach the switch"),
        "{said}"
    );
    let output = tool.run(&[&["status"][..], &both].concat()).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("this switch is the root"), "{said}");
    assert!(said.contains("switch2"), "{said}");
    let output = tool.run(&[&["--json", "health"][..], &both].concat()).await;
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json[1]["switch"], "switch2");
    assert_eq!(json[1]["findings"][0]["severity"], "problem");
    // The answers of the first one are stored.
    let output = tool
        .run(&[&["--json", "capture", "answers"][..], &both].concat())
        .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(json[0]["saved"].is_u64() && json[1]["failure"].is_string());
    // Also if it is about the password.
    tool.second.state().dead = false;
    tool.second.state().password = "another".to_owned();
    let output = tool.run(&[&["health"][..], &both].concat()).await;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(tool.second.state().logins, 1);
}

#[tokio::test]
async fn monitors_go_on_without_a_switch_whose_password_is_wrong() {
    let tool = Tool::new().await;
    tool.second.state().password = "another".to_owned();
    let said = tool
        .ok(&[
            "monitor", "--every", "1", "--count", "3", "-s", "switch", "-s", "switch2",
        ])
        .await;
    assert!(said.contains("switch2  FAILED"), "{said}");
    assert_eq!(said.matches("  switch  CPU").count(), 3, "{said}");
    assert_eq!(tool.second.state().logins, 1);
}

#[tokio::test]
async fn quiet_monitors_are_quiet_in_json_as_well() {
    let tool = Tool::new().await;
    let args = ["monitor", "--every", "1", "--count", "2", "--json"];
    let said = tool.ok(&[&args[..], &["--quiet"]].concat()).await;
    assert_eq!(said, "");
    let said = tool.ok(&args).await;
    assert_eq!(said.lines().count(), 2, "{said}");
}

#[tokio::test]
async fn ports_that_are_not_there_are_not_shown_as_nothing() {
    let tool = Tool::new().await;
    for (target, text) in [
        ("eee.9", "has no port 9"),
        ("rstp.40", "has no port 40"),
        ("stp.1", "has no ports"),
    ] {
        let said = tool.fails(&["settings", "get", target]).await;
        assert!(said.contains(text), "{target}: {said}");
    }
    tool.ok(&["settings", "get", "eee.8"]).await;
}

/// A name could pretend to be what this tool says.
#[tokio::test]
async fn devices_cannot_add_lines() {
    let tool = Tool::new().await;
    let name = "x\nNothing was changed";
    tool.fake
        .state()
        .set("/system/settings", "", "deviceName", json!(name));
    for args in [
        &["flash", "save", "--yes"][..],
        &["flash", "status"],
        &["status"],
        &["system"],
        &["set", "ports.1", "description=a", "--dry-run"],
        &["set", "ports.1", "description=a", "--yes"],
    ] {
        let output = tool.run(args).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        for stream in [output.stdout, output.stderr] {
            let said = String::from_utf8(stream).unwrap();
            assert!(
                !said.lines().any(|line| line.starts_with("Nothing was")),
                "{args:?}: {said}"
            );
        }
    }
}

#[tokio::test]
async fn flash_that_does_not_change_is_not_called_saved() {
    let tool = Tool::new().await;
    tool.ok(&["set", "system", "systemContact=x", "--yes"])
        .await;
    tool.fake.state().lies.insert("/system/save".to_owned());
    let said = tool.fails(&["flash", "save", "--yes", "--compare"]).await;
    assert!(said.contains("did not change"), "{said}");
    let said = tool.ok(&["flash", "status"]).await;
    assert!(said.contains("systemContact"), "{said}");
    tool.fake.state().lies.clear();
    tool.fake.state().loses_answers = 1;
    let said = tool.fails(&["flash", "save", "--yes"]).await;
    assert!(said.contains("may be saved"), "{said}");
    let said = tool.ok(&["flash", "status"]).await;
    assert!(said.contains("ANYTHING MAY BE SAVED"), "{said}");
}

#[tokio::test]
async fn flash_is_saved_when_asked_to() {
    let tool = Tool::new().await;
    tool.ok(&["set", "system", "systemContact=x", "--yes"])
        .await;
    let said = tool.ok(&["flash", "status"]).await;
    assert!(said.contains("systemContact"), "{said}");
    let said = tool.ok(&["flash", "save", "--yes", "--compare"]).await;
    assert!(said.contains("The contents of the flash changed"), "{said}");
    let said = tool.ok(&["flash", "status"]).await;
    assert!(said.contains("changed nothing that is not saved"), "{said}");
    assert!(
        said.contains("The settings are what this tool saved"),
        "{said}"
    );
    tool.ok(&["flash", "backup", "flash.bin", "--yes"]).await;
    let contents = std::fs::read_to_string(tool.path("flash.bin")).unwrap();
    assert!(contents.contains(PASSWORD));
    tool.fails(&["flash", "backup", "flash.bin", "--yes"]).await;
}

#[tokio::test]
async fn restarts_warn_of_what_gets_lost() {
    let tool = Tool::new().await;
    tool.ok(&["set", "system", "systemContact=x", "--yes"])
        .await;
    let said = tool.fails(&["restart"]).await;
    assert!(said.contains("systemContact"), "{said}");
    let said = tool.ok(&["restart", "--yes"]).await;
    assert!(said.contains("answers again"), "{said}");
    let state = tool.fake.state();
    assert!(!state.erased);
    assert_eq!(state.running, state.saved);
}

#[tokio::test]
async fn the_clock_is_set_and_never_set_back() {
    let tool = Tool::new().await;
    let output = tool.run(&["clock"]).await;
    let said = format!("{output:?}");
    for text in [
        "2000-01-02T03:4",
        "behind this computer's",
        "Nobody set the clock",
        "`clock set`",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let said = tool.fails(&["clock", "set"]).await;
    for text in [
        "clock: 2000-01-02T03:4",
        "time.timezone_state: 0 -> 1",
        "does nothing to the network",
        "sessions with the switch may end",
        "Nothing was changed",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let health = tool.ok(&["health"]).await;
    assert!(health.contains("`clock set` sets it"), "{health}");
    tool.ok(&["settings", "save", "before.json"]).await;
    tool.fake.state().ends_sessions_at_clock_jump = true;
    let said = tool.ok(&["clock", "set", "--yes"]).await;
    for text in [
        "The clock is set to 20",
        "The difference is ",
        "time.timezone_state: 0 -> 1",
        "`flash save --yes`",
        "falls behind when the switch restarts",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    assert_eq!(tool.fake.state().changes().len(), 1);
    let json: Value = serde_json::from_str(&tool.ok(&["clock", "--json"]).await).unwrap();
    assert_eq!(
        (&json["is_set"], &json["zone"]),
        (&json!(true), &json!("+00:00"))
    );
    assert!(json["ahead_s"].as_f64().unwrap().abs() < 5.0, "{json}");
    for args in [&["clock", "set", "--yes"][..], &["clock", "set"]] {
        let said = tool.ok(args).await;
        assert!(said.contains("The clock is right"), "{said}");
    }
    let said = tool.ok(&["health", "--all"]).await;
    assert!(said.contains("the clock is set"), "{said}");
    let said = tool.ok(&["flash", "status"]).await;
    assert!(said.contains("time.timezone_state"), "{said}");

    let said = tool.ok(&["settings", "diff", "before.json"]).await;
    assert_eq!(said, "time.timezone_state: 0 -> 1\n");
    let output = tool
        .run(&["settings", "restore", "before.json", "--yes"])
        .await;
    let said = String::from_utf8(output.stderr).unwrap();
    assert!(
        output.status.success() && said.contains("Skipping time.timezone_state"),
        "{said}"
    );
    assert_eq!(tool.fake.state().changes().len(), 1);
    assert!(tool.fake.state().clock() > YEAR_2000 + 200_000);
    let said = tool
        .fails(&["set", "time", "manualTime=2000-01-01T00:00:00+00:00"])
        .await;
    assert!(said.contains("`clock set` sets the clock"), "{said}");
}

/// Somebody turns time servers on right after the plan was made, which was that there is nothing to do.
#[tokio::test]
async fn what_was_not_announced_about_the_clock_is_not_changed() {
    let tool = Tool::new().await;
    let path = "/system/settings/time";
    tool.ok(&["clock", "set", "--yes"]).await;
    let old = tool.fake.state().received.len();
    let child = tool
        .command(&["clock", "set", "--yes"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    loop {
        {
            let mut state = tool.fake.state();
            let has_looked = state.received[old..]
                .iter()
                .any(|request| request.line() == "GET /api/system/settings/time");
            if has_looked {
                state.set(path, "", "sntpEnable", json!(true));
                state.set(path, "", "sntpTimeZone", json!("-05:00"));
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_micros(200)).await;
    }
    let output = child.wait_with_output().await.unwrap();
    let said = String::from_utf8(output.stderr).unwrap();
    // It may just have looked for the second time, and then it has nothing to do.
    if !output.status.success() {
        assert!(said.contains("changed since the plan was made"), "{said}");
        assert!(said.contains("time.sntpEnable: false -> true"), "{said}");
    }
    assert_eq!(tool.fake.state().get(path, "", "sntpEnable"), json!(true));
    let said = tool.fails(&["clock", "set"]).await;
    assert!(said.contains("time.sntpEnable: true -> false"), "{said}");
}

#[tokio::test]
async fn a_clock_that_is_ignored_is_a_failure() {
    let tool = Tool::new().await;
    tool.fake.state().ignores_time = true;
    let said = tool.fails(&["clock", "set", "--yes"]).await;
    assert!(
        said.contains("did not keep the change: time.manualTime"),
        "{said}"
    );
    assert!(
        said.contains("STILL THERE: time.timezone_state: 0 -> 1"),
        "{said}"
    );
    assert!(tool.fake.state().clock() < YEAR_2000 + 200_000);
}

#[tokio::test]
async fn new_passwords_are_read_from_the_standard_input() {
    let tool = Tool::new().await;
    let args = ["password", "change", "--yes"];
    let output = tool.runs_with(&args, "short").await;
    // Between 4 and 32 characters is fine, spaces are not.
    assert!(output.status.success(), "{output:?}");
    assert_eq!(tool.fake.state().password, "short");
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("`password` in the configuration"), "{said}");
    // The old one is tried once from now on.
    for _ in 0..4 {
        tool.fails(&["status"]).await;
    }
    assert!(!tool.fake.state().locked);
    for bad in ["", "abc\n", "two words\n", "password\n"] {
        let output = tool
            .runs_with(&["-s", "switch2", "password", "change", "--yes"], bad)
            .await;
        assert!(!output.status.success(), "{bad:?}");
    }
    assert!(tool.second.state().changes().is_empty());
}

#[tokio::test]
async fn rejected_passwords_are_tried_again_when_asked_to() {
    let tool = Tool::new().await;
    tool.fake.state().password = "another".to_owned();
    let error = tool.fails(&["status"]).await;
    assert!(
        error.contains("rejected the user name or password"),
        "{error}"
    );
    let error = tool.fails(&["ports"]).await;
    assert!(error.contains("not tried again"), "{error}");
    assert_eq!(tool.fake.state().logins, 1);
    tool.fake.state().password = PASSWORD.to_owned();
    tool.ok(&["password", "check", "--retry-password"]).await;
    tool.ok(&["ports"]).await;
}

#[tokio::test]
async fn the_address_is_changed_and_told() {
    let tool = Tool::new().await;
    let said = tool.ok(&["address", "set", "127.0.0.2/8", "--yes"]).await;
    assert!(
        said.contains("127.0.0.2") && said.contains("configuration file"),
        "{said}"
    );
    let error = tool.fails(&["status"]).await;
    assert!(error.contains("cannot reach the switch"), "{error}");
}

#[tokio::test]
async fn monitors_go_on_and_are_logged() {
    let tool = Tool::new().await;
    let args = [
        "monitor",
        "--every",
        "1",
        "--count",
        "3",
        "--log",
        "log.jsonl",
    ];
    let both = ["-s", "switch", "-s", "switch2"];
    let child = tool
        .command(&[&args[..], &both].concat())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    while tool.second.state().received.is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tool.fake.state().pull_cable("2");
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    tool.second.state().dead = true;
    let output = child.wait_with_output().await.unwrap();
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8(output.stdout).unwrap();
    assert!(said.contains("port 2: 1000 Mbps -> down"), "{said}");
    assert!(said.contains("switch2  FAILED"), "{said}");
    let log = std::fs::read_to_string(tool.path("log.jsonl")).unwrap();
    let lines: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 6);
    assert!(lines.iter().any(|line| line["failure"].is_string()));
    assert!(
        lines
            .iter()
            .any(|line| line["key"] == "switch" && line["ports"].is_array())
    );
    assert!(!log.contains("b8:7b:d4"), "{log}");
}

#[tokio::test]
async fn monitors_stop_when_the_password_is_wrong() {
    let tool = Tool::new().await;
    tool.fake.state().password = "another".to_owned();
    let error = tool.fails(&["monitor", "--every", "1"]).await;
    assert!(error.contains("rejected"), "{error}");
    assert_eq!(tool.fake.state().logins, 1);
}

#[cfg(unix)]
#[tokio::test]
async fn files_with_private_contents_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let tool = Tool::new().await;
    let answers = tool.path("answers/switch");
    std::fs::create_dir_all(&answers).unwrap();
    // An earlier capture with other permissions.
    std::fs::write(answers.join("status.json"), "old").unwrap();
    std::fs::set_permissions(
        answers.join("status.json"),
        PermissionsExt::from_mode(0o644),
    )
    .unwrap();
    tool.ok(&["capture", "answers"]).await;
    tool.ok(&["settings", "save", "saved.json"]).await;
    tool.ok(&["flash", "backup", "flash.bin", "--yes"]).await;
    tool.ok(&["monitor", "--count", "1", "--log", "log.jsonl"])
        .await;
    let files = std::fs::read_dir(&answers)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .chain(["saved.json", "flash.bin", "log.jsonl"].map(|name| tool.path(name)))
        .chain([tool.path("state/trendnet-teg3102ws-config/switch.json")]);
    for file in files {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{file:?}");
    }
    let captured = std::fs::read_to_string(answers.join("gvrp.json")).unwrap();
    let captured: Value = serde_json::from_str(&captured).unwrap();
    assert_eq!(captured["status"], 400);
    assert_eq!(captured["answer"]["restful_res"]["errCode"], 1);
}

#[cfg(unix)]
#[tokio::test]
async fn output_that_nobody_reads_is_no_problem() {
    let tool = Tool::new().await;
    for args in [&["ports"][..], &["areas"], &["health", "--all"]] {
        let mut child = tool
            .command(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
    }
}

#[tokio::test]
async fn fakes_are_on_this_computer() {
    let tool = Tool::new().await;
    let config = json!({"switch": {"ip": "192.0.2.1", "password": PASSWORD}});
    std::fs::write(tool.path("network.json"), config.to_string()).unwrap();
    let error = tool.fails(&["status"]).await;
    assert!(error.contains("on this computer"), "{error}");
}

#[tokio::test]
async fn sessions_end_when_asked_to() {
    let tool = Tool::new().await;
    tool.ok(&["ports", "--logout"]).await;
    let state = tool.fake.state();
    assert_eq!(state.received.last().unwrap().path, "/api/system/logout");
}
