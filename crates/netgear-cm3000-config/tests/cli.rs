//! The command-line tool against a fake modem.

mod support;

use std::process::{Output, Stdio};
use std::time::Duration;

use netgear_cm3000_config::Page;
use serde_json::{Value, json};
use support::{DOCSIS, FakeModem, LOG, PASSWORD, dashboard, form, redirect};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

const NEW_PASSWORD: &str = "made-up-new";

struct Tool {
    fake: FakeModem,
    dir: tempfile::TempDir,
}

impl Tool {
    async fn new() -> Self {
        let fake = FakeModem::start().await;
        let tool = Self {
            dir: tempfile::tempdir().unwrap(),
            fake,
        };
        tool.configure(
            &json!({
                "modem": { "ip": tool.fake.host(), "username": "admin", "password": PASSWORD },
            })
            .to_string(),
        );
        tool
    }

    fn configure(&self, text: &str) {
        std::fs::write(self.dir.path().join("network.json"), text).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_netgear-cm3000-config"));
        command
            .args(["--config", "network.json"])
            .args(args)
            .current_dir(self.dir.path())
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// Runs a command. Its output must not have passwords.
    async fn run(&self, args: &[&str]) -> Output {
        let output = self.command(args).output().await.unwrap();
        check_secrets(&output);
        output
    }

    /// Runs a command that has to end in some way. Returns its output.
    async fn ends(&self, status: i32, args: &[&str]) -> String {
        let output = self.run(args).await;
        assert_eq!(output.status.code(), Some(status), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    async fn ok(&self, args: &[&str]) -> String {
        self.ends(0, args).await
    }

    async fn json(&self, args: &[&str]) -> Value {
        self.json_with(0, args).await
    }

    async fn json_with(&self, status: i32, args: &[&str]) -> Value {
        let output = self.ends(status, &[args, &["--json"]].concat()).await;
        serde_json::from_str(&output).unwrap()
    }

    /// Runs a command that has to fail in some way. Returns its error.
    async fn fails(&self, status: i32, args: &[&str]) -> String {
        let output = self.run(args).await;
        assert_eq!(output.status.code(), Some(status), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    async fn set_password(&self, input: &str) -> Output {
        let mut child = self
            .command(&["set-password", "--yes"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).await.unwrap();
        drop(stdin);
        let output = child.wait_with_output().await.unwrap();
        check_secrets(&output);
        output
    }
}

fn check_secrets(output: &Output) {
    let text = format!("{output:?}");
    // Also as it is in forms and addresses.
    for secret in [PASSWORD, "p%26ss", NEW_PASSWORD] {
        assert!(!text.contains(secret), "{text}");
    }
}

/// Waits until the fake modem got this many forms.
async fn wait_for_posts(fake: &FakeModem, count: usize) {
    let arrive = async {
        while fake.posts().await.len() < count {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), arrive)
        .await
        .unwrap();
}

async fn kill(signal: &str, child: &Child) {
    let pid = child.id().unwrap().to_string();
    let mut kill = Command::new("kill");
    assert!(kill.args([signal, &pid]).status().await.unwrap().success());
}

const CHANGES: &[&[&str]] = &[
    &["reboot"],
    &["factory-reset"],
    &["set-frequency", "525000000"],
    &["set-lacp", "on"],
    &["set-lacp", "off"],
    &["set-password"],
];

#[tokio::test]
async fn pages_are_shown() {
    let tool = Tool::new().await;
    assert_eq!(
        tool.ok(&["status"]).await,
        "connection     Good\nmodem address  198.51.100.7\n"
    );
    assert_eq!(
        tool.json(&["status"]).await,
        json!({ "connection_status": "Good", "modem_ip": "198.51.100.7", "warnings": [] })
    );
    let text = tool.ok(&["docsis"]).await;
    assert!(
        text.contains(
            "2        Locked  QAM256      1   405000000 Hz  -14.9  35.4  13176176   21954696\n"
        ),
        "{text}"
    );
    let docsis = tool.json(&["docsis"]).await;
    assert_eq!(docsis["upstream"][0]["power"], "58.5 dBmV");
    assert_eq!(docsis["ofdm"], Value::Null);
    let text = tool.ok(&["logs"]).await;
    assert!(text.contains("Critical (3)"), "{text}");
    assert_eq!(tool.json(&["logs"]).await[0]["priority"], "Critical (3)");
    assert_eq!(tool.ok(&["show", "DashBoard"]).await, dashboard());
    let page = tool.json(&["show", "dashboard"]).await;
    assert_eq!(page["html"], dashboard());
}

#[tokio::test]
async fn readings_are_said_to_be_unverified() {
    let tool = Tool::new().await;
    for command in ["status", "docsis", "logs"] {
        let output = tool.run(&[command]).await;
        let note = String::from_utf8(output.stderr).unwrap();
        assert!(note.contains("not be verified"), "{note}");
    }
}

#[tokio::test]
async fn nothing_is_requested_without_a_confirmation() {
    let tool = Tool::new().await;
    for args in CHANGES {
        let error = tool.fails(1, args).await;
        assert!(error.contains("Confirm with --yes"), "{error}");
    }
    assert!(tool.fake.requests().await.is_empty());
}

#[tokio::test]
async fn wrong_arguments_are_usage_errors() {
    let tool = Tool::new().await;
    for args in [
        &["set-lacp", "--yes"][..],
        &["set-lacp", "true", "--yes"],
        &["set-frequency", "-1", "--yes"],
        &["set-frequency", "4294967296", "--yes"],
        &["set-password", NEW_PASSWORD, "--yes"],
        &["set-https", "on", "--yes"],
        &["refresh"],
        &["show", "goform"],
    ] {
        let output = tool.command(args).output().await.unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    }
    assert!(tool.fake.requests().await.is_empty());
}

#[tokio::test]
async fn changes_are_sent_and_not_confirmed() {
    let tool = Tool::new().await;
    for args in CHANGES.iter().filter(|args| ***args != ["set-password"]) {
        let args = [args, &["--yes"][..]].concat();
        let text = tool.ends(4, &args).await;
        assert!(text.starts_with("Sent, not confirmed."), "{text}");
        let json = tool.json_with(4, &args).await;
        assert_eq!(
            json,
            json!({ "sent": args[0], "confirmed": false, "http_status": 200, "error": null })
        );
    }
    assert_eq!(tool.fake.posts().await.len(), 2 * 2 * 5);
}

#[tokio::test]
async fn new_passwords_are_read_from_the_standard_input() {
    let tool = Tool::new().await;
    let output = tool.set_password(&format!("{NEW_PASSWORD}\r\n")).await;
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let note = String::from_utf8(output.stderr).unwrap();
    assert!(note.contains("Keep both passwords"), "{note}");
    let requests = tool.fake.requests().await;
    let body = String::from_utf8(requests.last().unwrap().body.clone()).unwrap();
    assert!(
        body.contains(&format!(
            "&sysNewPasswd={NEW_PASSWORD}&sysConfirmPasswd={NEW_PASSWORD}&"
        )),
        "{body}"
    );

    for bad in [
        "",
        "\n",
        "short\n",
        "two lines\nof text\n",
        &format!("valid-pass{}other", "\n".repeat(1200)),
        "\u{feff}hunter22\n",
        "hunter22 \n",
        &"x".repeat(5000),
    ] {
        let output = tool.set_password(bad).await;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
    }
    assert_eq!(tool.fake.requests().await.len(), requests.len());
}

#[tokio::test]
async fn failed_changes_are_told_apart() {
    let tool = Tool::new().await;
    // Sent, and answered in an odd way.
    tool.fake.state().submitted = redirect(302, "/");
    for args in CHANGES.iter().filter(|args| ***args != ["set-password"]) {
        let error = tool.fails(3, &[args, &["--yes"][..]].concat()).await;
        assert!(
            error.contains("was sent") && error.contains("login page"),
            "{error}"
        );
        if args[0] == "factory-reset" {
            assert!(error.contains("firmware can get corrupted"), "{error}");
        }
        let json = tool.json_with(3, &[args, &["--yes"][..]].concat()).await;
        assert_eq!(
            (&json["sent"], &json["confirmed"], &json["http_status"]),
            (&json!(args[0]), &json!(false), &Value::Null)
        );
        assert!(json["error"].as_str().unwrap().contains("login page"));
    }
    let output = tool.set_password(NEW_PASSWORD).await;
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Keep both passwords"), "{error}");
    tool.fake.state().submitted = ResponseTemplate::new(500);
    let json = tool.json_with(3, &["reboot", "--yes"]).await;
    assert_eq!(json["http_status"], 500);
    // Not sent.
    tool.fake
        .state()
        .set_page(Page::RouterStatus, form("Other"));
    let error = tool.fails(1, &["reboot", "--yes"]).await;
    assert!(
        error.contains("nothing was sent") && error.contains("/goform/Other?id="),
        "{error}"
    );
    assert!(!error.contains("Sending"), "{error}");
    let error = tool.fails(1, &["set-frequency", "525", "--yes"]).await;
    assert!(error.contains("Hz"), "{error}");
}

#[tokio::test]
async fn wrong_passwords_are_explained() {
    let tool = Tool::new().await;
    tool.fake.state().password = "another".to_owned();
    for args in [
        &["status"][..],
        &["docsis"],
        &["logs"],
        &["reboot", "--yes"],
    ] {
        let error = tool.fails(1, args).await;
        assert!(error.contains("password is wrong"), "{error}");
    }
    // Whatever the modem shows is shown, but not without a warning.
    let output = tool.run(&["show", "DashBoard"]).await;
    assert!(output.status.success());
    let note = String::from_utf8(output.stderr).unwrap();
    assert!(note.contains("login form"), "{note}");
}

#[tokio::test]
async fn pages_are_shown_with_their_status() {
    let tool = Tool::new().await;
    tool.fake.state().password = "another".to_owned();
    tool.fake.state().no_session = Some(ResponseTemplate::new(403).set_body_string("made-up"));
    let output = tool.run(&["show", "DashBoard"]).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "made-up");
    assert!(String::from_utf8(output.stderr).unwrap().contains("403"));
    let page = tool.json_with(1, &["show", "DashBoard"]).await;
    assert_eq!(
        (&page["http_status"], &page["html"]),
        (&json!(403), &json!("made-up"))
    );
    let error = tool.fails(1, &["status"]).await;
    assert!(error.contains("login"), "{error}");
    let logins = tool.fake.posts().await.len();
    let page = tool.ok(&["show", "Login"]).await;
    assert!(page.contains("/goform/Login?id="), "{page}");
    assert_eq!(tool.fake.posts().await.len(), logins);
}

/// What the modem sends decides neither how much memory is used, nor whether the tool panics.
#[tokio::test]
async fn long_values_are_shown() {
    let tool = Tool::new().await;
    let long = "x".repeat(70_000);
    tool.fake
        .state()
        .set_page(Page::DocsisStatus, DOCSIS.replace("QAM256", &long));
    let row = r"<tr><docsDevEvTime>1<\/docsDevEvTime><docsDevEvLevel>2<\/docsDevEvLevel><docsDevEvText>3<\/docsDevEvText><\/tr>";
    let rows = row.replace('1', &long) + &row.repeat(5000) + &row.replace('3', &long);
    tool.fake
        .state()
        .set_page(Page::EventLog, format!("var xmlFormat = \"{rows}\";"));
    for command in ["docsis", "logs"] {
        let text = tool.ok(&[command]).await;
        assert!(text.contains(&long));
        assert!(text.len() < 2 * 70_000 + 5010 * 200, "{}", text.len());
    }
}

/// A change is told apart from one that was not sent, however the tool ends.
#[tokio::test]
async fn stopping_the_tool_does_not_hide_a_change() {
    let never = || ResponseTemplate::new(200).set_delay(Duration::from_secs(600));
    for (signal, json) in [
        ("-INT", false),
        ("-TERM", true),
        ("-HUP", true),
        ("-KILL", false),
    ] {
        let tool = Tool::new().await;
        tool.fake.state().submitted = never();
        let mut args = vec!["factory-reset", "--yes"];
        args.extend(json.then_some("--json"));
        let child = tool
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_posts(&tool.fake, 2).await;
        kill(signal, &child).await;
        let output = child.wait_with_output().await.unwrap();
        check_secrets(&output);
        let note = String::from_utf8(output.stderr).unwrap();
        assert!(
            note.contains("Sending factory-reset.") && note.contains("firmware can get corrupted"),
            "{note}"
        );
        if signal != "-KILL" {
            assert_eq!(output.status.code(), Some(3), "{note}");
            assert!(note.contains("not known"), "{note}");
        }
        if json {
            let json: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["sent"], "factory-reset");
            assert!(json["error"].is_string());
        } else {
            assert!(output.stdout.is_empty());
        }
    }
    // Before the change was sent.
    let tool = Tool::new().await;
    tool.fake.state().right_password = never();
    let child = tool
        .command(&["reboot", "--yes"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_posts(&tool.fake, 1).await;
    kill("-TERM", &child).await;
    let output = child.wait_with_output().await.unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("before the change was sent"), "{error}");
}

/// Another run would end this one's session, or make its form number invalid.
#[tokio::test]
async fn runs_wait_for_each_other() {
    let tool = Tool::new().await;
    let config = std::fs::File::open(tool.dir.path().join("network.json")).unwrap();
    for args in [&["status"][..], &["set-lacp", "off", "--yes"]] {
        config.lock().unwrap();
        let requests = tool.fake.requests().await.len();
        let mut child = tool
            .command(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut notes = BufReader::new(child.stderr.take().unwrap()).lines();
        let note = notes.next_line().await.unwrap().unwrap();
        assert!(note.contains("Waiting for another run"), "{note}");
        assert_eq!(tool.fake.requests().await.len(), requests);
        config.unlock().unwrap();
        while notes.next_line().await.unwrap().is_some() {}
        assert!(child.wait().await.unwrap().code().is_some());
        assert!(tool.fake.requests().await.len() > requests);
    }
    assert_eq!(
        tool.fake.posts().await.last().unwrap(),
        "/goform/PortTrunkingSetting"
    );
}

#[tokio::test]
async fn text_from_the_modem_does_not_control_the_terminal() {
    let tool = Tool::new().await;
    let evil = "\u{1b}]0;x\u{7}\u{9b}2J\u{202e}";
    tool.fake
        .state()
        .set_page(Page::DashBoard, dashboard().replace("Good", evil));
    tool.fake
        .state()
        .set_page(Page::EventLog, LOG.replace("Critical", evil));
    for args in [
        &["status"][..],
        &["logs"],
        &["status", "--json"],
        &["logs", "--json"],
    ] {
        let text = tool.ok(args).await;
        assert!(
            !text.contains(['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}']),
            "{text:?}"
        );
    }
    assert_eq!(tool.json(&["status"]).await["connection_status"], evil);
    tool.fake.state().set_page(Page::DashBoard, "");
    tool.fake
        .state()
        .set_page(Page::RouterStatus, form(&format!("{evil}/")));
    let error = tool.fails(1, &["reboot", "--yes"]).await;
    assert!(
        !error.contains(['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}']),
        "{error:?}"
    );
}

#[tokio::test]
async fn bytes_that_are_not_text_are_noticed() {
    let tool = Tool::new().await;
    Mock::given(wiremock::matchers::path("/DashBoard.htm"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(b"caf\xe9".to_vec(), "text/html"))
        .with_priority(1)
        .mount(&tool.fake.server)
        .await;
    let output = tool.run(&["show", "DashBoard"]).await;
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "caf\u{fffd}");
    let note = String::from_utf8(output.stderr).unwrap();
    assert!(note.contains("not UTF-8"), "{note}");
}

#[tokio::test]
async fn configuration_errors_do_not_quote_values() {
    let tool = Tool::new().await;
    for (text, expected) in [
        ("{", "line 1"),
        ("{}", "\"modem\""),
        (r#"{ "modem": "made-up-new" }"#, "\"ip\""),
        (
            r#"{ "modem": { "ip": "127.0.0.1:9", "username": "admin" } }"#,
            "\"password\"",
        ),
        (
            r#"{ "modem": { "ip": "127.0.0.1:9", "username": "admin", "password": 1234567 } }"#,
            "\"password\"",
        ),
        (
            r#"{ "modem": { "ip": "192.168.100.1/made-up-new", "username": "a", "password": "b" } }"#,
            "address",
        ),
        (
            r#"{ "modem": { "ip": "a:made-up-new@192.168.100.1", "username": "a", "password": "b" } }"#,
            "address",
        ),
        (
            r#"{ "modem": { "ip": "127.0.0.1:9", "username": "admin", "password": "" } }"#,
            "empty",
        ),
    ] {
        tool.configure(text);
        let error = tool.fails(1, &["status"]).await;
        assert!(
            error.contains(expected) && !error.contains("1234567"),
            "{error}"
        );
    }
    let error = tool.fails(1, &["status", "-c", "missing.json"]).await;
    assert!(error.contains("missing.json"), "{error}");
}

#[tokio::test]
async fn proxies_are_not_used() {
    let tool = Tool::new().await;
    let proxy = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200))
        .mount(&proxy)
        .await;
    let output = tool
        .command(&["status"])
        .envs(
            ["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"].map(|name| (name, proxy.uri())),
        )
        .env_remove("no_proxy")
        .env_remove("NO_PROXY")
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(proxy.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn closed_pipes_are_not_failures() {
    let tool = Tool::new().await;
    for (status, args) in [
        (0, &["docsis"][..]),
        (0, &["show", "DocsisStatus"]),
        (4, &["reboot", "--yes"]),
        (4, &["reboot", "--yes", "--json"]),
    ] {
        let mut child = tool
            .command(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        drop(child.stderr.take());
        let output = child.wait_with_output().await.unwrap();
        assert_eq!(output.status.code(), Some(status), "{args:?}: {output:?}");
    }
}

#[tokio::test]
async fn help_says_what_was_never_verified() {
    let tool = Tool::new().await;
    for args in [&["--help"][..], &["-h"], &["set-lacp", "--help"]] {
        tool.ok(args).await;
    }
    let help = tool.ok(&["--help"]).await;
    assert!(help.contains("Nothing was verified on hardware"), "{help}");
}
