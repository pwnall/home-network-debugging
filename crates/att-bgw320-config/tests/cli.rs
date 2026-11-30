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
            .stdin(Stdio::null());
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
    let pid = child.id().unwrap().to_string();
    let killed = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .await
        .unwrap();
    assert!(killed.success());
    assert!(!child.wait().await.unwrap().success());
    assert_eq!(tool.fake.state().get("dosprotect", "reflexive"), "off");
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
