//! Runs the command-line tool against fake switches.
//!
//! It runs in a directory of its own, with its own configuration and memory, so that no test can find the real ones.
//! `--fake` makes it refuse addresses that are not this computer's.

use std::ffi::OsStr;
use std::fmt::Debug;
use std::path::PathBuf;
use std::process::{Output, Stdio};

use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;

use super::{FakeSwitch, OTHER_SWITCH_MAC, PASSWORD, USER};

pub struct Tool {
    pub fake: FakeSwitch,
    pub second: FakeSwitch,
    /// Stands for the home network's router.
    pub router: Option<TcpListener>,
    pub dir: tempfile::TempDir,
}

impl Tool {
    pub async fn new() -> Self {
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

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn command(&self, args: &[impl AsRef<OsStr>]) -> Command {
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

    pub async fn run(&self, args: &[impl AsRef<OsStr>]) -> Output {
        self.command(args).output().await.unwrap()
    }

    /// Runs a command that has to succeed. Returns its output.
    pub async fn ok(&self, args: &[impl AsRef<OsStr> + Debug]) -> String {
        let output = self.run(args).await;
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that has to fail. Returns everything that it says.
    pub async fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap() + &String::from_utf8(output.stderr).unwrap()
    }

    pub async fn runs_with(&self, args: &[&str], input: &str) -> Output {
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

/// Sends a signal to a run of the tool.
#[cfg(unix)]
pub async fn signal(child: &tokio::process::Child, name: &str) {
    let pid = child.id().unwrap().to_string();
    let sent = Command::new("kill")
        .args([name, &pid])
        .status()
        .await
        .unwrap();
    assert!(sent.success());
}
