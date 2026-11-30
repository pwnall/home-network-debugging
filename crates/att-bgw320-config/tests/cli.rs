//! The command-line tool against a fake gateway.

mod support;

use std::path::PathBuf;
use std::process::{Output, Stdio};

use support::{CODE, DEFAULT_CODE, FakeGateway, WIFI_KEY};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

struct Tool {
    fake: FakeGateway,
    dir: tempfile::TempDir,
}

impl Tool {
    async fn new() -> Self {
        let fake = FakeGateway::start().await;
        let dir = tempfile::tempdir().unwrap();
        let config = serde_json::json!({
            "gateway": {
                "ip": fake.host(),
                "access-code": CODE,
                "default-access-code": DEFAULT_CODE,
            },
            "other": {},
        });
        std::fs::write(dir.path().join("network.json"), config.to_string()).unwrap();
        Self { fake, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_att-bgw320-config"));
        command
            .arg("--config")
            .arg(self.path("network.json"))
            .args(args)
            .current_dir(self.dir.path())
            .env("XDG_RUNTIME_DIR", self.path("run"))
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

    /// Runs a command that has to fail. Returns its error.
    async fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args).await;
        assert!(!output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    }
}

#[tokio::test]
async fn every_output_is_free_of_secrets() {
    let tool = Tool::new().await;
    for args in [
        &["show", "wconfig"][..],
        &["--json", "show", "wconfig"],
        &["settings", "get", "wconfig"],
        &["--json", "settings", "get", "wconfig"],
        &["settings", "save", "snapshot.json"],
        &["set", "wconfig", "key11=made-up-wifi-key-2", "--dry-run"],
        &["set", "wconfig", "key11=made-up-wifi-key-2"],
        &["--json", "set", "wconfig", "key11=made-up-wifi-key-3"],
    ] {
        let output = tool.run(args).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = format!("{output:?}");
        assert!(
            !text.contains(WIFI_KEY) && !text.contains(CODE),
            "{args:?}: {text}"
        );
    }
    let saved = std::fs::read_to_string(tool.path("snapshot.json")).unwrap();
    assert!(!saved.contains(WIFI_KEY), "{saved}");
    assert_eq!(
        tool.fake.state().get("wconfig", "key11"),
        "made-up-wifi-key-3"
    );
}

#[tokio::test]
async fn runs_share_one_session() {
    let tool = Tool::new().await;
    for _ in 0..3 {
        tool.ok(&["settings", "get", "syslog"]).await;
    }
    assert_eq!(tool.fake.state().session_count(), 1);
    tool.ok(&["--no-saved-session", "settings", "get", "syslog"])
        .await;
    assert_eq!(tool.fake.state().session_count(), 2);
}

#[tokio::test]
async fn settings_are_saved_compared_and_restored() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    // Never overwritten.
    tool.fails(&["settings", "save", "before.json"]).await;
    tool.ok(&["set", "syslog", "syslog=on", "location=192.0.2.9"])
        .await;
    tool.ok(&["set", "events", "bbevent=off"]).await;
    let diff = tool.ok(&["settings", "diff", "before.json"]).await;
    assert!(diff.contains(r#"syslog.syslog: "off" -> "on""#), "{diff}");
    assert!(diff.contains(r#"events.bbevent: "on" -> "off""#), "{diff}");
    tool.ok(&["settings", "save", "after.json"]).await;
    let offline = tool
        .ok(&["settings", "diff", "before.json", "after.json"])
        .await;
    assert_eq!(offline, diff);

    let saves = tool.fake.state().saves;
    tool.ok(&["settings", "restore", "before.json", "--dry-run"])
        .await;
    assert_eq!(tool.fake.state().saves, saves);
    tool.ok(&["settings", "restore", "before.json", "--page", "events"])
        .await;
    assert_eq!(tool.fake.state().get("events", "bbevent"), "on");
    assert_eq!(tool.fake.state().get("syslog", "syslog"), "on");
    tool.ok(&["settings", "restore", "before.json"]).await;
    let diff = tool.ok(&["settings", "diff", "before.json"]).await;
    assert_eq!(diff, "No differences.\n");
}

#[tokio::test]
async fn failed_changes_fail_the_command() {
    let tool = Tool::new().await;
    let error = tool.fails(&["set", "syslog", "syslog=on"]).await;
    assert!(
        error.contains("invalid IP address") && error.contains("rolled back"),
        "{error}"
    );
    assert!(
        tool.fails(&["set", "syslog", "syslog"])
            .await
            .contains("NAME=VALUE")
    );
    assert!(
        tool.fails(&["set", "nothing", "a=b"])
            .await
            .contains("not a page")
    );
    let error = tool
        .fails(&["set", "syslog", "sylog=on", "--dry-run"])
        .await;
    assert!(error.contains("sylog"), "{error}");
}

#[tokio::test]
async fn dangerous_commands_need_a_confirmation() {
    let tool = Tool::new().await;
    for args in [
        &["reset", "connection"][..],
        &["reset", "factory"],
        &["speed-test"],
        &["access-code", "reset"],
        &["access-code", "change"],
        &["form", "reset", "@ResetConn"],
        &["form", "logs", "@Clear"],
        &["form", "update", "@Update"],
    ] {
        let error = tool.fails(args).await;
        assert!(error.contains("--yes"), "{args:?}: {error}");
    }
    assert!(tool.fake.state().requests.is_empty());
    tool.ok(&["reset", "connection", "--yes"]).await;
    assert!(
        tool.fake
            .state()
            .requests
            .contains(&"POST /cgi-bin/reset.ha".to_owned())
    );
}

#[tokio::test]
async fn pages_that_can_cut_the_connection_are_guarded() {
    let tool = Tool::new().await;
    let output = tool
        .run(&[
            "set",
            "dosprotect",
            "algsip=on",
            "--hold",
            "0",
            "--grace",
            "0",
        ])
        .await;
    let text = String::from_utf8(output.stderr).unwrap();
    // Whether the change is kept depends on this computer's Internet connection.
    assert!(text.contains("Guard: changing dosprotect"), "{text}");
    let output = tool.run(&["set", "events", "bbevent=off"]).await;
    assert_eq!(String::from_utf8(output.stderr).unwrap(), "");
    tool.ok(&["set", "dosprotect", "reflexive=on", "--no-guard"])
        .await;
    assert_eq!(tool.fake.state().get("dosprotect", "reflexive"), "on");
}

#[cfg(unix)]
#[tokio::test]
async fn signals_undo_a_guarded_change() {
    let tool = Tool::new().await;
    let mut child = tool
        .command(&[
            "set",
            "dosprotect",
            "reflexive=on",
            "--hold",
            "600",
            "--grace",
            "600",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The watch starts right after the change.
    while tool.fake.state().get("dosprotect", "reflexive") == "off" {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    signal(&child, "-TERM").await;
    assert!(!child.wait().await.unwrap().success());
    assert_eq!(tool.fake.state().get("dosprotect", "reflexive"), "off");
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

/// Waits until a guarded change was made.
async fn wait_until(tool: &Tool, page: &str, name: &str, value: &str) {
    while tool.fake.state().get(page, name) != value {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn guards_survive_the_end_of_their_terminal() {
    for name in ["-HUP", "-INT"] {
        let tool = Tool::new().await;
        let mut child = tool
            .command(&["set", "dosprotect", "reflexive=on", "--hold", "600"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_until(&tool, "dosprotect", "reflexive", "on").await;
        // Nobody reads the output any more.
        drop(child.stdout.take());
        drop(child.stderr.take());
        signal(&child, name).await;
        assert_eq!(child.wait().await.unwrap().code(), Some(1));
        assert_eq!(tool.fake.state().get("dosprotect", "reflexive"), "off");
    }
}

#[tokio::test]
async fn guards_do_not_block_other_commands() {
    let tool = Tool::new().await;
    let mut child = tool
        .command(&["set", "dosprotect", "reflexive=on", "--hold", "600"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_until(&tool, "dosprotect", "reflexive", "on").await;
    tool.ok(&["system"]).await;
    tool.ok(&["settings", "get", "syslog"]).await;
    child.kill().await.unwrap();
}

/// A saved file that differs from the gateway on three pages.
async fn three_differences(tool: &Tool) {
    tool.ok(&["settings", "save", "before.json"]).await;
    let mut state = tool.fake.state();
    for (page, name, value) in [
        ("dosprotect", "reflexive", "on"),
        ("events", "bbevent", "off"),
        ("wconfig", "wl80211on", "on"),
    ] {
        state
            .settings
            .get_mut(page)
            .unwrap()
            .insert(name.into(), value.into());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn restoring_stops_when_told_to() {
    let tool = Tool::new().await;
    three_differences(&tool).await;
    let child = tool
        .command(&["settings", "restore", "before.json", "--hold", "600"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_until(&tool, "dosprotect", "reflexive", "off").await;
    signal(&child, "-TERM").await;
    let output = child.wait_with_output().await.unwrap();
    assert!(!output.status.success());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("not restored: events"), "{text}");
    let state = tool.fake.state();
    assert_eq!(state.get("dosprotect", "reflexive"), "on");
    assert_eq!(state.get("events", "bbevent"), "off");
    // This page comes earlier.
    assert_eq!(state.get("wconfig", "wl80211on"), "off");
}

#[tokio::test]
async fn one_bad_page_does_not_keep_others_from_being_restored() {
    let tool = Tool::new().await;
    three_differences(&tool).await;
    let path = tool.path("before.json");
    let mut saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    // A choice and a setting that an update removed.
    saved["pages"]["dosprotect"]["fields"]["reflexive"] = "sometimes".into();
    saved["pages"]["events"]["fields"]["gone"] = "on".into();
    std::fs::write(&path, saved.to_string()).unwrap();
    let planned = tool
        .ok(&["settings", "restore", "before.json", "--dry-run"])
        .await;
    assert!(
        planned.contains("Skipping") || !planned.contains("gone"),
        "{planned}"
    );
    let error = tool
        .fails(&["settings", "restore", "before.json", "--no-guard"])
        .await;
    assert!(error.contains("dosprotect was not changed"), "{error}");
    assert!(error.contains("Skipping events.gone"), "{error}");
    let state = tool.fake.state();
    assert_eq!(state.get("events", "bbevent"), "on");
    assert_eq!(state.get("wconfig", "wl80211on"), "off");
}

#[tokio::test]
async fn every_command_can_print_json() {
    let tool = Tool::new().await;
    tool.ok(&["settings", "save", "before.json"]).await;
    for args in [
        &["status"][..],
        &["health"],
        &["system"],
        &["broadband"],
        &["lan"],
        &["devices"],
        &["nat"],
        &["logs"],
        &["speed"],
        &["pages"],
        &["show", "syslog"],
        &["settings", "get", "syslog"],
        &["settings", "save", "other.json"],
        &["settings", "diff", "before.json"],
        &["set", "events", "bbevent=off", "--dry-run"],
        &["set", "events", "bbevent=off"],
        &["set", "dosprotect", "algsip=on", "--no-guard"],
        &["settings", "restore", "before.json", "--dry-run"],
        &["settings", "restore", "before.json", "--no-guard"],
        &["form", "services", "Service=x", "extMinPort=1", "@Add"],
        &["ping", "192.0.2.1"],
        &["reset", "connection", "--yes"],
        &["access-code", "check"],
        &["capture", "pages"],
    ] {
        let text = tool.ok(&[&["--json"], args].concat()).await;
        let json = serde_json::from_str::<serde_json::Value>(&text);
        assert!(json.is_ok(), "{args:?}: {text}");
    }
    let shown: serde_json::Value =
        serde_json::from_str(&tool.ok(&["--json", "show", "syslog"]).await).unwrap();
    let port = shown["forms"][0]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|field| field["name"] == "port")
        .unwrap();
    assert_eq!(port["value"], "514");
}

#[cfg(unix)]
#[tokio::test]
async fn files_with_private_contents_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let tool = Tool::new().await;
    let pages = tool.path("pages");
    std::fs::create_dir(&pages).unwrap();
    std::fs::set_permissions(&pages, PermissionsExt::from_mode(0o755)).unwrap();
    // An earlier capture with other permissions.
    std::fs::write(pages.join("wconfig.html"), "old").unwrap();
    tool.ok(&["capture", "pages"]).await;
    tool.ok(&["settings", "save", "saved.json"]).await;
    tool.ok(&["monitor", "--count", "1", "--log", "log.jsonl"])
        .await;
    let files = std::fs::read_dir(&pages)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .chain([tool.path("saved.json"), tool.path("log.jsonl")]);
    for file in files {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{file:?}");
    }
    let captured = std::fs::read_to_string(pages.join("wconfig.html")).unwrap();
    assert!(captured.contains("wl80211on"), "{captured}");
}

#[tokio::test]
async fn unfinished_forms_are_errors() {
    let tool = Tool::new().await;
    let error = tool.fails(&["form", "services", "Service=game"]).await;
    assert!(error.contains("button"), "{error}");
}

#[tokio::test]
async fn questions_after_a_reset_are_not_successes() {
    let tool = Tool::new().await;
    tool.fake.state().reset_asks = true;
    let error = tool.fails(&["reset", "restart", "--yes"]).await;
    assert!(error.contains("Continue"), "{error}");
}

#[tokio::test]
async fn new_codes_are_read_from_the_standard_input() {
    let tool = Tool::new().await;
    let mut child = tool
        .command(&["access-code", "change", "--yes"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"made-up-code-2\n").await.unwrap();
    drop(stdin);
    assert!(child.wait().await.unwrap().success());
    assert_eq!(tool.fake.state().code, "made-up-code-2");

    tool.ok(&["access-code", "reset", "--yes"]).await;
    assert_eq!(tool.fake.state().code, DEFAULT_CODE);
    // The configuration file still has the first code.
    let error = tool.fails(&["access-code", "check"]).await;
    assert!(
        error.contains("rejected") && !error.contains(CODE),
        "{error}"
    );
}

#[tokio::test]
async fn connections_are_watched_without_a_session() {
    let tool = Tool::new().await;
    let text = tool.ok(&["connection", "--seconds", "1"]).await;
    assert!(text.contains("gateway: up"), "{text}");
    // Only a TCP connection, which the fake gateway does not count.
    assert!(tool.fake.state().requests.is_empty());
    let line = tool.ok(&["--json", "connection", "--seconds", "1"]).await;
    let json: serde_json::Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
    assert!(json["up"].is_boolean(), "{json}");
}

#[tokio::test]
async fn monitors_log_each_reading() {
    let tool = Tool::new().await;
    tool.ok(&[
        "monitor",
        "--every",
        "1",
        "--count",
        "2",
        "--log",
        "log.jsonl",
    ])
    .await;
    let log = std::fs::read_to_string(tool.path("log.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["wan_up"], true);
    // Status pages are open, and the monitor has a session of its own.
    assert_eq!(tool.fake.state().login_attempts, 0);
}

#[tokio::test]
async fn monitors_survive_outages() {
    let tool = Tool::new().await;
    tool.fake.state().failing = 1;
    let output = tool.ok(&["monitor", "--every", "1", "--count", "2"]).await;
    assert!(
        output.lines().next().unwrap().contains("FAILED"),
        "{output}"
    );
    assert_eq!(output.lines().count(), 2, "{output}");
}

#[tokio::test]
async fn health_names_problems_first() {
    let tool = Tool::new().await;
    let output = tool.ok(&["health"]).await;
    assert!(output.starts_with("PROBLEM"), "{output}");
    assert!(output.contains("port 1 runs at 100 Mbps"), "{output}");
    let json: serde_json::Value =
        serde_json::from_str(&tool.ok(&["--json", "health"]).await).unwrap();
    assert!(
        json.as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["severity"] == "good")
    );
}

#[tokio::test]
async fn configuration_mistakes_are_explained() {
    let tool = Tool::new().await;
    let error = tool.fails(&["--gateway-key", "nothing", "status"]).await;
    assert!(error.contains("nothing"), "{error}");
    let error = tool.fails(&["--gateway-key", "other", "status"]).await;
    assert!(error.contains("access-code"), "{error}");
    // Needs neither a configuration nor a gateway.
    let output = Command::new(env!("CARGO_BIN_EXE_att-bgw320-config"))
        .arg("pages")
        .current_dir("/")
        .output()
        .await
        .unwrap();
    assert!(String::from_utf8(output.stdout).unwrap().contains("ippass"));
}
