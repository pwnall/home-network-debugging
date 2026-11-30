//! The command-line tool, with made-up files and units.

#[path = "support/fake_unit.rs"]
mod fake_unit;
mod support;

use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::time::Duration;

use fake_unit::{FakeUnit, status};
use nest_wifi_pro_ethernet::CaptureWriter;
use serde_json::{Value, json};
use support::{
    Bpdu, OTHER, OTHER_IP, PHONE, ROUTER, ROUTER_IP, START, Wire, call, dhcp_offer, dhcp_probe,
    frame, mdns_answer, mdns_question, router_ad, ssdp, tagged,
};
use tokio::process::{Child, Command};

struct Tool {
    dir: tempfile::TempDir,
}

impl Tool {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Writes the configuration file.
    fn configure(&self, json: &Value) {
        std::fs::write(self.path("network.json"), json.to_string()).unwrap();
    }

    /// Writes a capture file. Returns its name.
    fn save(&self, name: &'static str, wire: Wire) -> &'static str {
        let mut writer = CaptureWriter::create(&self.path(name)).unwrap();
        for (seconds, data) in &wire.sorted().frames {
            writer.write(&frame(*seconds, data)).unwrap();
        }
        writer.finish().unwrap();
        name
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nest-check"));
        command
            .arg("--config")
            .arg(self.path("network.json"))
            .args(args)
            .current_dir(self.dir.path())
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

    /// Runs a command that has to fail. Returns its output and its error.
    async fn fails(&self, args: &[&str]) -> (String, String) {
        let output = self.run(args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8(output.stderr).unwrap(),
        )
    }

    async fn json(&self, args: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend(args);
        serde_json::from_str(&self.ok(&all).await).unwrap()
    }
}

/// A capture with something of everything.
fn busy() -> Wire {
    Wire::new()
        .every(2.0, 60.0, |_| Bpdu::LOST.frame())
        .every(30.0, 60.0, |number| {
            dhcp_probe(ROUTER, START + 30 * u64::from(number))
        })
        .at(1.0, dhcp_offer(OTHER, OTHER_IP))
        .at(2.5, mdns_answer(ROUTER, ROUTER_IP, "_matter", 5540, 120))
        .at(3.0, mdns_question(PHONE, OTHER_IP, "_ipps"))
        .at(4.0, router_ad(OTHER, 1800))
        .at(5.0, tagged(&call(PHONE), 7))
}

#[tokio::test]
async fn files_are_summed_up() {
    let tool = Tool::new();
    tool.configure(&json!({ "router": { "ip": "192.0.2.1" } }));
    let file = tool.save("busy.pcap", busy());
    let text = tool.ok(&["read", file]).await;
    for part in [
        "39 frames in 60.0 s. Lost: an unknown number.",
        "bridge 61440 78:2d:7e:00:00:01 (TRENDnet",
        "names the root 30976 (28672 + 2304) b8:7b:d4:00:00:01 (Google",
        "b8:7b:d4:00:00:01, seen by its DHCP probes",
        "DHCP probe: 3 times, every 30.0 s",
        "clock: +0.0 s, if",
        "offers: _matter._tcp on port 5540",
        "default router for 1800 s",
        "192.0.2.99, answers: 1, from 02:00:00:00:00:09",
        "Findings, as for the home network",
        "PROBLEM  STP       bridge 78:2d:7e:00:00:01: a Nest unit is the root bridge",
        "PROBLEM  DHCP      192.0.2.99 answers as a DHCP server",
        "NOTICE   IPv6      02:00:00:00:00:09",
    ] {
        assert!(text.contains(part), "{part:?} is not in\n{text}");
    }
    // Lists of everybody are private.
    assert!(!text.contains("f0:ef:86:00:00:01"), "{text}");
    let all = tool.ok(&["read", file, "--senders", "--events"]).await;
    assert!(all.contains("f0:ef:86:00:00:01 (Google"), "{all}");
    assert!(all.contains("looks for: _ipps._tcp"), "{all}");
    assert!(all.contains("WiFi unit b8:7b:d4:00:00:01, by its DHCP probes"));
    // The same each time.
    assert_eq!(text, tool.ok(&["read", file]).await);
}

#[tokio::test]
async fn files_are_summed_up_as_json() {
    let tool = Tool::new();
    let file = tool.save("busy.pcap", busy());
    let json = tool.json(&["read", file]).await;
    assert_eq!(json["report"]["frames"], 39);
    assert_eq!(json["report"]["end"]["reason"], "done");
    assert_eq!(json["report"]["vlans"]["7"], 1);
    assert_eq!(json["report"]["left_out"]["bpdus_of_bridges"], 0);
    assert_eq!(json["network"], "home");
    assert_eq!(json["findings"][0]["severity"], "problem");
    assert!(json["report"].get("senders").is_none());
    let all = tool.json(&["read", file, "--senders", "--events"]).await;
    assert_eq!(all["report"]["senders"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn good_captures_are_good() {
    let tool = Tool::new();
    let file = tool.save(
        "good.pcap",
        Wire::new().every(2.0, 60.0, |_| Bpdu::GOOD.frame()),
    );
    let text = tool.ok(&["read", file]).await;
    assert!(text.contains("Good: 1. --all lists them."), "{text}");
    assert!(!text.contains("NOTICE") && !text.contains("PROBLEM"));
    let text = tool.ok(&["read", file, "--all"]).await;
    assert!(text.contains("at the other end of the cable"), "{text}");
}

#[tokio::test]
async fn files_can_be_from_the_network_of_the_gateway() {
    let tool = Tool::new();
    tool.configure(&json!({ "router": { "ip": "192.0.2.1" }, "gateway": { "ip": "192.0.2.99" } }));
    let wire = Wire::new()
        .at(0.0, dhcp_offer(OTHER, OTHER_IP))
        .at(1.0, router_ad(OTHER, 1800));
    let file = tool.save("gateway.pcap", wire);
    let home = tool.ok(&["read", file]).await;
    assert!(home.contains("PROBLEM  DHCP"), "{home}");
    let gateway = tool.ok(&["read", file, "--network", "gateway"]).await;
    assert!(
        gateway.contains("Findings, as for the network of the gateway\n  none"),
        "{gateway}"
    );
}

#[tokio::test]
async fn damaged_files_are_reported_and_fail() {
    let tool = Tool::new();
    let file = tool.save("cut.pcap", busy());
    let whole = std::fs::read(tool.path(file)).unwrap();
    std::fs::write(tool.path(file), &whole[..whole.len() - 1]).unwrap();
    let (text, error) = tool.fails(&["read", file]).await;
    assert!(text.contains("38 frames"), "{text}");
    assert!(text.contains("ENDED BY AN ERROR"), "{text}");
    assert!(text.contains("PROBLEM  capture"), "{text}");
    assert!(error.contains("after 38 frames"), "{error}");
    let (json, _) = tool.fails(&["--json", "read", file]).await;
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["report"]["end"]["reason"], "failed");
}

#[tokio::test]
async fn other_files_fail_without_output() {
    let tool = Tool::new();
    std::fs::write(tool.path("text"), "hello, this is text").unwrap();
    for (file, part) in [
        ("missing", "cannot read missing: "),
        ("text", "neither pcap nor pcapng"),
        (".", "cannot read ."),
    ] {
        let (text, error) = tool.fails(&["read", file]).await;
        assert_eq!(text, "", "{file}");
        assert!(error.starts_with("Error: "), "{error}");
        assert!(error.contains(part), "{error}");
    }
}

#[tokio::test]
async fn text_from_the_network_cannot_control_the_terminal() {
    let tool = Tool::new();
    let evil = "NOTIFY * HTTP/1.1\r\nSERVER: MiniUPnPd\x1b[31m\u{9b}2J\u{202e}\r\nNT: \x1b]0;x\x07\r\n\r\n";
    let file = tool.save(
        "evil.pcap",
        Wire::new().at(0.0, ssdp(ROUTER, ROUTER_IP, evil)),
    );
    for args in [
        &["read", file, "--senders"][..],
        &["--json", "read", file, "--senders"],
    ] {
        let text = tool.ok(args).await;
        assert!(text.contains("MiniUPnPd"), "{text}");
        let odd: Vec<_> = text
            .chars()
            .filter(|c| (c.is_control() && *c != '\n') || *c == '\u{202e}')
            .collect();
        assert!(odd.is_empty(), "{odd:?}");
    }
}

#[tokio::test]
async fn nobody_has_to_read_the_output() {
    let tool = Tool::new();
    let file = tool.save("busy.pcap", busy());
    for json in [false, true] {
        let mut args = vec!["read", file, "--senders", "--events"];
        if json {
            args.push("--json");
        }
        let mut child = tool
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        drop(child.stderr.take());
        assert!(child.wait().await.unwrap().success());
    }
}

#[tokio::test]
async fn arguments_are_checked() {
    let tool = Tool::new();
    for args in [
        &[][..],
        &["read"],
        &["capture", "eth9", "--seconds", "0"],
        &["monitor", "192.0.2.1", "--every", "0"],
        // Too often for a real unit.
        &["monitor", "192.0.2.1", "--every", "9"],
        &["monitor", "127.0.0.1:1", "unit.invalid", "--every", "9"],
        &["monitor", "127.0.0.1:1", "--count", "0"],
        &["read", "file", "--network", "other"],
        &["--interface", "eth9"],
    ] {
        let output = tool.run(args).await;
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty());
    }
    let help = tool.ok(&["--help"]).await;
    assert!(
        help.starts_with("Watches what Nest WiFi Pro units"),
        "{help}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn interfaces_are_checked_before_capturing() {
    let tool = Tool::new();
    for (args, part) in [
        (
            &["capture", "no-such-if0"][..],
            "there is no network interface",
        ),
        (&["capture", "../lo"], "there is no network interface"),
        (&["capture", "lo"], "lo is not an Ethernet interface"),
        (&["capture"], "there is no file"),
        (&["capture", "lo", "--write", "x.pcap"], "not an Ethernet"),
    ] {
        let (text, error) = tool.fails(args).await;
        assert_eq!(text, "", "{args:?}");
        assert!(error.contains(part), "{args:?}: {error}");
    }
    assert!(!tool.path("x.pcap").exists());
    tool.configure(&json!({ "primary": { "eth-main": { "interface": "no-such-if1" } } }));
    let (_, error) = tool.fails(&["capture"]).await;
    assert!(error.contains("primary.eth-main.interface"), "{error}");
}

#[tokio::test]
async fn units_are_shown_and_judged() {
    let tool = Tool::new();
    let root = FakeUnit::with(&status("root", 90_061)).await;
    let mut old = status("leaf", 60);
    old["software"]["softwareVersion"] = json!("1\u{1b}[2J");
    let leaf = FakeUnit::with(&old).await;
    tool.configure(&json!({ "router": { "ip": root.host(), "leaves": [leaf.host()] } }));
    let text = tool.ok(&["units"]).await;
    for part in [
        "root  1 d 1 h 1 min",
        "public",
        "mesh-6000mhz, channel 37",
        "\\u{1b}[2J",
        "the units run different versions",
        "restarted 1 min ago",
        "its table of addresses",
    ] {
        assert!(text.contains(part), "{part:?} is not in\n{text}");
    }
    // Neither the address nor what else the units say.
    assert!(!text.contains("198.51.100.7") && !text.contains("private"));
    assert!(!text.contains('\u{1b}'));
    // Units that are named are the only ones.
    let host = leaf.host();
    let json = tool.json(&["units", &host, &host]).await;
    assert_eq!(json["units"].as_array().unwrap().len(), 1);
    assert_eq!(json["units"][0]["status"]["role"], "leaf");
    assert_eq!(json["units"][0]["status"]["wan_address"], "198.51.100.7");
    assert_eq!(json["units"][0]["status"]["unreliable_links"]["wan"], false);
    assert_eq!((root.requests().await, leaf.requests().await), (1, 2));
}

#[tokio::test]
async fn units_that_do_not_answer_fail_the_command() {
    let tool = Tool::new();
    let there = FakeUnit::with(&status("root", 90_000)).await;
    let other = FakeUnit::new().await;
    let args = ["units", &there.host(), &other.host()];
    let (text, error) = tool.fails(&args).await;
    assert!(text.contains("root"), "{text}");
    assert!(error.contains("HTTP status 404"), "{error}");
    let (_, error) = tool.fails(&["units"]).await;
    assert!(error.contains("Name the units' addresses"), "{error}");
    let (_, error) = tool.fails(&["units", "192.0.2.1/reboot"]).await;
    assert!(error.contains("is not the address of a host"), "{error}");
    // What is not an address is nobody's business, if it comes from the file with the passwords.
    for router in [
        json!({ "ip": "my s3cret" }),
        json!({ "ip": "192.0.2.1", "leaves": ["my s3cret"] }),
    ] {
        tool.configure(&json!({ "router": router }));
        for command in ["units", "monitor", "save-status"] {
            let (_, error) = tool.fails(&[command]).await;
            assert!(error.contains("than the address of a host"), "{error}");
            assert!(!error.contains("s3cret"), "{error}");
        }
    }
}

#[tokio::test]
async fn monitors_show_what_happens() {
    let tool = Tool::new();
    let fake = FakeUnit::new().await;
    fake.answer_times(1, &status("root", 90_000)).await;
    let mut restarted = status("root", 5);
    restarted["wan"]["localIpAddress"] = json!("192.168.1.65");
    fake.answer_times(1, &restarted).await;
    let host = fake.host();
    let args = [
        "monitor",
        &host,
        "--every",
        "1",
        "--count",
        "3",
        "--log",
        "log.jsonl",
    ];
    let text = tool.ok(&args).await;
    for part in [
        "restarted, 5 s ago",
        "WAN address public -> private",
        "does not answer (",
        "0 of 1 units answer",
        "HTTP status 404",
    ] {
        assert!(text.contains(part), "{part:?} is not in\n{text}");
    }
    let log = std::fs::read_to_string(tool.path("log.jsonl")).unwrap();
    let lines: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["events"], json!([]));
    assert_eq!(lines[1]["events"][0]["event"], "restarted");
    assert_eq!(lines[1]["units"][0]["status"]["uptime_seconds"], 5);
    assert!(lines[2]["units"][0]["error"].is_string());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let log = std::fs::metadata(tool.path("log.jsonl")).unwrap();
        assert_eq!(log.permissions().mode() & 0o777, 0o600);
    }
}

#[tokio::test]
async fn quiet_monitors_only_show_events() {
    let tool = Tool::new();
    let fake = FakeUnit::with(&status("root", 90_000)).await;
    let host = fake.host();
    let args = ["monitor", &host, "--every", "1", "--count", "2", "--quiet"];
    assert_eq!(tool.ok(&args).await, "");
    let lines = tool
        .ok(&["--json", "monitor", &host, "--every", "1", "--count", "2"])
        .await;
    assert_eq!(lines.lines().count(), 2);
}

#[tokio::test]
async fn a_monitor_without_any_answer_fails() {
    let tool = Tool::new();
    let fake = FakeUnit::new().await;
    let args = ["monitor", &fake.host(), "--every", "1", "--count", "1"];
    let (_, error) = tool.fails(&args).await;
    assert!(error.contains("no unit ever answered"), "{error}");
    assert!(error.contains("HTTP status 404"), "{error}");
}

#[tokio::test]
async fn monitors_say_why_a_unit_does_not_answer() {
    let tool = Tool::new();
    let there = FakeUnit::with(&status("root", 90_000)).await;
    let other = FakeUnit::new().await;
    let hosts = [there.host(), other.host()];
    let args = [
        "monitor", &hosts[0], &hosts[1], "--every", "1", "--count", "2",
    ];
    let text = tool.ok(&args).await;
    // Once in an event, and once without it.
    let gone = format!("{}: does not answer (", hosts[1]);
    assert_eq!(text.matches(&gone).count(), 1, "{text}");
    assert_eq!(text.matches("HTTP status 404").count(), 2, "{text}");
    assert_eq!(text.matches("1 of 2 units answer").count(), 2, "{text}");
}

#[tokio::test]
async fn monitors_can_share_a_log() {
    let tool = Tool::new();
    let unit = FakeUnit::with(&status("x\u{9b}2J\u{202e}", 90_000)).await;
    let host = unit.host();
    let monitor = || {
        let args = [
            "monitor",
            &host,
            "--every",
            "1",
            "--count",
            "4",
            "--log",
            "log.jsonl",
        ];
        tool.command(&args).output()
    };
    let outputs = tokio::join!(monitor(), monitor(), monitor(), monitor());
    for output in [outputs.0, outputs.1, outputs.2, outputs.3] {
        assert!(output.unwrap().status.success());
    }
    let log = std::fs::read_to_string(tool.path("log.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 16);
    for line in log.lines() {
        let line: Value = serde_json::from_str(line).unwrap_or_else(|_| panic!("{line}"));
        assert_eq!(line["units"][0]["status"]["role"], "x\u{9b}2J\u{202e}");
    }
    // Somebody may look at the log in a terminal.
    assert!(log.chars().all(|c| !c.is_control() || c == '\n'));
    assert!(!log.contains('\u{202e}'));
}

/// Waits for something, and not forever.
async fn wait_for(mut condition: impl AsyncFnMut() -> bool) {
    let start = std::time::Instant::now();
    while !condition().await {
        assert!(start.elapsed() < Duration::from_secs(60), "too slow");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits for the end of a program, which has to be soon. Its output must not be read, or be short.
async fn end_of(mut child: Child) -> Output {
    let soon = Duration::from_secs(20);
    tokio::time::timeout(soon, child.wait())
        .await
        .expect("the program does not end")
        .unwrap();
    child.wait_with_output().await.unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn monitors_end_when_nobody_reads_them() {
    // Also if they have nothing to say.
    for args in [&["--every", "1"][..], &["--every", "3600", "--quiet"]] {
        let tool = Tool::new();
        let fake = FakeUnit::with(&status("root", 90_000)).await;
        let host = fake.host();
        let mut all = vec!["monitor", &host];
        all.extend(args);
        let mut child = tool
            .command(&all)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for(async || fake.requests().await > 0).await;
        drop(child.stdout.take());
        let output = end_of(child).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(fake.requests().await < 5);
    }
}

#[tokio::test]
async fn monitors_with_a_log_go_on_when_nobody_reads_them() {
    let tool = Tool::new();
    let fake = FakeUnit::with(&status("root", 90_000)).await;
    let host = fake.host();
    let args = [
        "monitor",
        &host,
        "--every",
        "1",
        "--count",
        "3",
        "--log",
        "log.jsonl",
    ];
    let mut child = tool.command(&args).stdout(Stdio::piped()).spawn().unwrap();
    drop(child.stdout.take());
    assert!(end_of(child).await.status.success());
    let log = std::fs::read_to_string(tool.path("log.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 3);
}

#[cfg(unix)]
#[tokio::test]
async fn signals_end_a_monitor_whose_reader_is_stuck() {
    // Nobody is there, so each gives an error. Together they are more than a pipe has room for.
    let hosts: Vec<_> = (0..1000)
        .map(|number| format!("127.1.{}.{}:1", number / 250, number % 250 + 1))
        .collect();
    for signal in ["-INT", "-TERM", "-HUP"] {
        let tool = Tool::new();
        let mut args = vec!["--json", "monitor", "--every", "3600", "--log", "log.jsonl"];
        args.extend(hosts.iter().map(String::as_str));
        let mut child = tool
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stuck = child.stdout.take();
        let log = tool.path("log.jsonl");
        wait_for(async || std::fs::metadata(&log).is_ok_and(|log| log.len() > 100_000)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let pid = child.id().unwrap().to_string();
        let sent = Command::new("kill").args([signal, &pid]).status();
        assert!(sent.await.unwrap().success());
        let output = end_of(child).await;
        // No unit answered.
        assert_eq!(output.status.code(), Some(1), "{signal}: {output:?}");
        drop(stuck);
    }
}

#[tokio::test]
async fn long_outputs_arrive_whole() {
    let tool = Tool::new();
    let wire = Wire::new().every(1.0, 20_000.0, |number| {
        let cost = 1 + number % 2;
        Bpdu {
            cost,
            ..Bpdu::SECOND
        }
        .frame()
    });
    let file = tool.save("long.pcap", wire);
    let text = tool.ok(&["read", file, "--events"]).await;
    assert_eq!(text.matches("from the root").count(), 20_000);
    assert!(text.contains("Left out: "), "the report comes last");
}

#[cfg(unix)]
#[tokio::test]
async fn signals_end_a_monitor() {
    for signal in ["-INT", "-TERM", "-HUP"] {
        let tool = Tool::new();
        let fake = FakeUnit::with(&status("root", 90_000)).await;
        let child = tool
            .command(&["monitor", &fake.host(), "--every", "3600"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for(async || fake.requests().await > 0).await;
        let pid = child.id().unwrap().to_string();
        let sent = Command::new("kill").args([signal, &pid]).status();
        assert!(sent.await.unwrap().success());
        let output = end_of(child).await;
        assert!(output.status.success(), "{signal}: {output:?}");
    }
}

#[tokio::test]
async fn statuses_are_saved_as_they_are() {
    let tool = Tool::new();
    let body = status("root", 90_000);
    let fake = FakeUnit::with(&body).await;
    let missing = FakeUnit::new().await;
    let args = [
        "--json",
        "save-status",
        &fake.host(),
        "--directory",
        "data/statuses",
    ];
    let saved: Value = serde_json::from_str(&tool.ok(&args).await).unwrap();
    assert_eq!(saved["saved"][0]["host"], fake.host());
    assert_eq!(saved["saved"][0]["not_understood"], Value::Null);
    assert_eq!(saved["failed"], json!([]));
    let saved = tool.path(saved["saved"][0]["file"].as_str().unwrap());
    let text = std::fs::read_to_string(&saved).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), body);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&saved), 0o600);
        assert_eq!(mode(saved.parent().unwrap()), 0o700);
    }
    // The others are saved if one does not answer.
    let hosts = [missing.host(), fake.host()];
    let args = ["save-status", &hosts[0], &hosts[1], "--directory", "more"];
    let (text, error) = tool.fails(&args).await;
    assert!(text.contains("Saved more/"), "{text}");
    assert!(error.contains("HTTP status 404"), "{error}");
    let args = ["--json", "save-status", &hosts[0], "--directory", "more"];
    let (json, _) = tool.fails(&args).await;
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["saved"], json!([]));
    assert_eq!(json["failed"][0]["host"], hosts[0]);
    let error = json["failed"][0]["error"].as_str().unwrap();
    assert!(error.contains("HTTP status 404"), "{error}");
}

#[tokio::test]
async fn statuses_that_are_not_understood_are_saved() {
    let tool = Tool::new();
    let body = json!({ "newShape": { "system": status("root", 1) } });
    let fake = FakeUnit::with(&body).await;
    let host = fake.host();
    let args = ["--json", "save-status", &host, "--directory", "."];
    let saved: Value = serde_json::from_str(&tool.ok(&args).await).unwrap();
    let saved = &saved["saved"][0];
    let what = saved["not_understood"].as_str().unwrap();
    assert!(what.contains("none of the values"), "{what}");
    let text = std::fs::read_to_string(tool.path(saved["file"].as_str().unwrap())).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), body);
    let (text, error) = tool.fails(&["units", &host]).await;
    assert_eq!(text, "");
    assert!(error.contains("does not answer like a Nest"), "{error}");
}

#[tokio::test]
async fn statuses_can_be_saved_at_the_same_time() {
    let tool = Tool::new();
    let fake = FakeUnit::with(&status("root", 90_000)).await;
    let host = fake.host();
    let args = ["save-status", &host, "--directory", "statuses"];
    let save = || tool.command(&args).output();
    let outputs = tokio::join!(save(), save(), save());
    for output in [outputs.0, outputs.1, outputs.2] {
        let output = output.unwrap();
        assert!(output.status.success(), "{output:?}");
    }
    let files = std::fs::read_dir(tool.path("statuses")).unwrap();
    assert_eq!(files.count(), 3);
}

#[cfg(unix)]
#[tokio::test]
async fn other_statuses_are_read_if_one_cannot_be_saved() {
    use std::os::unix::fs::PermissionsExt;
    let tool = Tool::new();
    let units = [
        FakeUnit::with(&status("root", 1)).await,
        FakeUnit::with(&status("leaf", 1)).await,
    ];
    let directory = tool.path("full");
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    if std::fs::write(directory.join("x"), "").is_ok() {
        eprintln!("This user may write everywhere, so there is nothing to test.");
        return;
    }
    let hosts = [units[0].host(), units[1].host()];
    let args = [
        "--json",
        "save-status",
        &hosts[0],
        &hosts[1],
        "--directory",
        "full",
    ];
    let (json, error) = tool.fails(&args).await;
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["failed"].as_array().unwrap().len(), 2);
    assert_eq!(error.matches("cannot create full/").count(), 2, "{error}");
}

#[tokio::test]
async fn the_configuration_only_matters_if_it_is_needed() {
    let tool = Tool::new();
    std::fs::write(tool.path("network.json"), "{\"password\": s3cret}").unwrap();
    let fake = FakeUnit::with(&status("root", 90_000)).await;
    let host = fake.host();
    let file = tool.save("busy.pcap", busy());
    // A report is judged as far as that goes, and says what was not checked.
    let output = tool.run(&["read", file]).await;
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("was not checked"), "{text}");
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Note: ") && error.contains("not valid JSON"));
    assert!(!error.contains("s3cret"), "{error}");
    // Nothing of the file is needed.
    let output = tool.run(&["units", &host]).await;
    assert!(output.status.success() && output.stderr.is_empty());
    let mut commands = vec!["units", "monitor", "save-status"];
    if cfg!(target_os = "linux") {
        commands.push("capture");
    }
    for command in commands {
        let (text, error) = tool.fails(&[command]).await;
        assert_eq!(text, "");
        assert!(error.contains("not valid JSON"), "{error}");
        assert!(!error.contains("s3cret"), "{error}");
    }
}
