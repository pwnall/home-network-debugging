//! The tool with a fake NetworkManager.

use std::path::PathBuf;
use std::process::{Output, Stdio};

use host_network::Settings;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStderr, Command};

use super::Fake;

/// The kernel is the real one, so these are names that no computer has.
const ETHERNET: [&str; 2] = ["aaeth1", "aaeth2"];

pub const LAYOUT: &str = r#"{
    "primary": {
        "eth-main": { "interface": "aaeth1", "ip": "192.0.2.2" },
        "eth-spare": { "interface": "aaeth2", "ip": "198.51.100.2" }
    },
    "switch": { "ip": "192.0.2.1" },
    "wifi": { "ap-name": "network", "password": "the password" },
    "backup-wifi": { "ap-name": "other network", "password": "the other password" }
}"#;

pub struct Rig {
    pub fake: Fake,
    pub directory: TempDir,
    /// What the guard watches instead of the Internet.
    pub listener: TcpListener,
}

impl Rig {
    pub async fn new() -> Self {
        let fake = Fake::with_ethernet(ETHERNET);
        let directory = tempfile::tempdir().unwrap();
        fake.listen(&directory.path().join("bus"));
        std::fs::write(directory.path().join("network.json"), LAYOUT).unwrap();
        Self {
            fake,
            directory,
            listener: super::listener().await,
        }
    }

    /// With an adapter that the kernel knows, and a profile that is right for it.
    pub async fn with_loopback() -> Self {
        let rig = Self::new().await;
        rig.fake.state().add_device("lo", 1);
        rig.fake.store(loopback());
        rig.fake.activate("loop", "lo");
        rig
    }

    pub fn file(&self, name: &str) -> String {
        self.directory
            .path()
            .join(name)
            .to_str()
            .unwrap()
            .to_owned()
    }

    pub fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_host-network"));
        command
            .args(["--config", &self.file("network.json")])
            .args(arguments)
            // The real NetworkManager must not be reached.
            .env(
                "DBUS_SYSTEM_BUS_ADDRESS",
                format!("unix:path={}", self.file("bus")),
            )
            .env("XDG_STATE_HOME", self.file("state"))
            .kill_on_drop(true);
        command
    }

    pub async fn run(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().await.unwrap()
    }

    pub async fn good(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments).await;
        let text = String::from_utf8(output.stdout).unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{arguments:?}: {text}{error}");
        text
    }

    /// Runs a command that has to fail, and returns what it says about that.
    pub async fn bad(&self, arguments: &[&str]) -> String {
        let output = self.run(arguments).await;
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{arguments:?}: {error}");
        error + &String::from_utf8(output.stdout).unwrap()
    }

    /// Arguments for a short guard that does not need the Internet.
    pub fn guarded<'a>(&self, arguments: &[&'a str]) -> Vec<&'a str> {
        let address = self.listener.local_addr().unwrap().to_string();
        let more = [
            "--hold",
            "0",
            "--settle",
            "0",
            "--retry",
            "0",
            "--check",
            address.leak(),
        ];
        [arguments, &more[..]].concat()
    }

    /// The only document that a command prints, and whether the command was successful.
    pub async fn json(&self, arguments: &[&str]) -> (bool, serde_json::Value) {
        let output = self.run(&[arguments, &["--json"]].concat()).await;
        let text = String::from_utf8(output.stdout).unwrap();
        let json = serde_json::from_str(&text);
        let json = json.unwrap_or_else(|error| panic!("{arguments:?}: {error}: {text}"));
        (output.status.success(), json)
    }

    /// The files to go back to.
    pub fn stored(&self) -> Vec<PathBuf> {
        let directory = self.directory.path().join("state/host-network");
        let entries = std::fs::read_dir(directory).into_iter().flatten();
        let mut files: Vec<_> = entries.map(|entry| entry.unwrap().path()).collect();
        files.retain(|file| file.extension().is_some_and(|ending| ending == "json"));
        files.sort();
        files
    }

    /// Starts a command, and waits until its guard says something.
    pub async fn start(
        &self,
        arguments: &[&str],
        until: &str,
    ) -> (Child, Lines<BufReader<ChildStderr>>) {
        Self::wait_until(self.command(arguments), until).await
    }

    /// The same for another command.
    pub async fn wait_until(
        mut command: Command,
        until: &str,
    ) -> (Child, Lines<BufReader<ChildStderr>>) {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        loop {
            let line = lines.next_line().await.unwrap();
            if line.expect(until).contains(until) {
                return (child, lines);
            }
        }
    }
}

/// A profile that is right for the loopback adapter, as far as the kernel is concerned.
pub fn loopback() -> Settings {
    let mut settings = Settings::ethernet("loop", "lo").unwrap();
    for (name, value) in [
        ("ipv4.method", "manual"),
        ("ipv4.addresses", "127.0.0.1/8"),
        ("ipv6.method", "link-local"),
    ] {
        settings.set(name, value).unwrap();
    }
    settings
}
