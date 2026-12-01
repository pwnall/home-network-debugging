//! The command-line tool's commands about firmware, against fake switches and made-up files.

mod support;

use std::process::{Output, Stdio};
use std::time::Duration;

use serde_json::{Value, json};
use support::firmware::{Ends, Older, Shown, make_older};
use support::made_up::{Firmware, Member, sha1};
use support::tool::{Tool, commands, signal};
use support::{
    CHECK_CODE, COMMUNITY, FACTORY_PASSWORD, FakeSwitch, OTHER_SWITCH_MAC, PASSWORD,
    SECOND_ADDRESS, SERIAL, SWITCH_MAC, State,
};
use trendnet_teg3102ws_config::firmware::{FirmwareMemory, WriteEnd};
use trendnet_teg3102ws_config::{Mac, Store};

const CONSENT: [&str; 2] = ["--yes", "--i-know"];

/// The default is not enough for something that cannot be undone.
const ON_SWITCH: [&str; 2] = ["-s", "switch"];

/// A tool with a file, and with a switch that is ready for it.
struct Bench {
    tool: Tool,
    firmware: Firmware,
    /// The file, and what has to be said about it.
    file: Vec<String>,
}

impl Bench {
    async fn new() -> Self {
        let mut bench = Self {
            tool: Tool::new().await,
            firmware: Firmware::default(),
            file: Vec::new(),
        };
        bench.prepare("switch").await;
        bench.file = bench.write("fw.zip", &bench.firmware);
        bench
    }

    /// Makes a switch ready: its settings are saved, and the tool restarted it a day ago, as otherwise nothing shows which
    /// partition runs.
    async fn prepare(&self, key: &str) {
        self.tool.ok(&["-s", key, "flash", "save", "--yes"]).await;
        self.tool.ok(&["-s", key, "restart", "--yes"]).await;
        self.let_pass(key, 100_000);
        self.switch(key).state().received.clear();
    }

    fn switch(&self, key: &str) -> &FakeSwitch {
        match key {
            "switch" => &self.tool.fake,
            _ => &self.tool.second,
        }
    }

    fn store(&self, key: &str) -> Store {
        let directory = self.tool.path("state/trendnet-teg3102ws-config");
        Store::open(&directory, key).unwrap()
    }

    fn mac(&self, key: &str) -> Mac {
        self.switch(key).state().mac.parse().unwrap()
    }

    /// As if so many seconds passed. The switch goes on running.
    fn let_pass(&self, key: &str, seconds: u64) {
        self.switch(key).state().let_pass(seconds);
        self.store(key)
            .update_firmware(self.mac(key), |memory| make_older(memory, seconds))
            .unwrap();
    }

    /// The same for both switches.
    fn let_all_pass(&self, seconds: u64) {
        for key in ["switch", "switch2"] {
            self.let_pass(key, seconds);
        }
    }

    /// What must never have happened, with neither of the switches.
    #[track_caller]
    fn unharmed(&self) {
        for fake in [&self.tool.fake, &self.tool.second] {
            let state = fake.state();
            assert!(state.firmware.harm.is_empty(), "{:?}", state.firmware.harm);
            assert!(!state.erased);
        }
    }

    /// The arguments of an installation into the second switch.
    fn second_installation(&self) -> Vec<&str> {
        self.with_file(&["-s", "switch2", "firmware", "install"], &CONSENT)
    }

    /// Installs, starts and verifies the file in the second switch.
    async fn update_second(&self) {
        succeeded(&self.tool.run(&self.second_installation()).await);
        for command in [
            &["firmware", "activate", "2", "--yes", "--i-know"][..],
            &["restart", "--yes"],
            &["firmware", "verify"],
        ] {
            self.tool.ok(&[&["-s", "switch2"], command].concat()).await;
        }
    }

    /// Writes a file. Returns its name, and what has to be said about it.
    fn write(&self, name: &str, firmware: &Firmware) -> Vec<String> {
        let data = firmware.package();
        std::fs::write(self.tool.path(name), &data).unwrap();
        let mut args = vec![name.to_owned(), "--sha1".to_owned(), sha1(&data)];
        for digest in firmware.accepted() {
            args.push("--accept".to_owned());
            args.push(digest);
        }
        args
    }

    /// The arguments of a command that takes the file.
    fn with_file<'a>(&'a self, command: &[&'a str], more: &[&'a str]) -> Vec<&'a str> {
        let file = self.file.iter().map(String::as_str);
        command
            .iter()
            .copied()
            .chain(file)
            .chain(more.iter().copied())
            .collect()
    }

    async fn install(&self, more: &[&str]) -> Output {
        let args = self.with_file(
            &["firmware", "install"],
            &[&CONSENT, &ON_SWITCH, more].concat(),
        );
        self.tool.run(&args).await
    }

    /// The arguments of an installation.
    fn installation(&self) -> Vec<&str> {
        self.with_file(&["-s", "switch", "firmware", "install"], &CONSENT)
    }

    /// Chooses a partition for the next start.
    async fn activate(&self, partition: &str) -> Output {
        let command = ["firmware", "activate", partition];
        self.tool
            .run(&[&command[..], &CONSENT, &ON_SWITCH].concat())
            .await
    }

    fn memory(&self) -> FirmwareMemory {
        let mac = SWITCH_MAC.parse().unwrap();
        self.store("switch").firmware_of(mac).unwrap()
    }

    fn sent(&self) -> Vec<String> {
        self.tool.fake.state().change_lines()
    }

    async fn until(&self, is_so: impl Fn(&State) -> bool) {
        for _ in 0..3000 {
            if is_so(&self.tool.fake.state()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("it did not become so");
    }

    async fn until_writing(&self) {
        self.until(|state| state.firmware.is_writing()).await;
    }
}

fn text(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
        + &String::from_utf8(output.stderr.clone()).unwrap()
}

#[track_caller]
fn succeeded(output: &Output) -> String {
    assert!(output.status.success(), "{output:?}");
    text(output)
}

#[track_caller]
fn failed(output: &Output) -> String {
    failed_with(output, 1)
}

#[track_caller]
fn failed_with(output: &Output, code: i32) -> String {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    text(output)
}

#[tokio::test]
async fn files_are_checked_without_a_switch() {
    let bench = Bench::new().await;
    // Neither a switch nor a configuration is there.
    let args = bench.with_file(&["firmware", "check"], &["--config", "nothing.json"]);
    let check = async |more: &[&str]| {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_trendnet-teg3102ws-config"))
            .args(&args)
            .args(more)
            .current_dir(bench.tool.dir.path())
            .env_clear()
            .output()
            .await
            .unwrap()
    };
    // Those of tests are smaller than real ones.
    let said = failed(&check(&[]).await);
    assert!(said.contains("too little for one"), "{said}");
    let said = succeeded(&check(&["--fake"]).await);
    for text in [
        "version: 1.00.17",
        "IMG-1.00.17, ",
        "made 2027/3/4_05:06",
        "TPE-3102WS, TEG-3102WS, hardware v1.0R",
        "- Made up",
        "iss_imagecheck.sh",
        "NOT AS IN 1.00.16",
        "as given",
        "Nothing speaks against this file",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    assert!(bench.tool.fake.state().received.is_empty());
    // What was not looked at is a problem.
    let said = failed(&bench.tool.run(&["firmware", "check", "fw.zip"]).await);
    assert!(said.contains("DO NOT INSTALL"), "{said}");
    assert!(
        said.contains("iss_nand_imageupgrade_with_rescue.sh"),
        "{said}"
    );
    // The file in it.
    std::fs::write(
        bench.tool.path("TEG-3102WS_fw_v1.00.17.imag"),
        bench.firmware.imag(),
    )
    .unwrap();
    let mut args = bench.file.clone();
    args.drain(..3);
    let mut imag = vec!["firmware", "check", "TEG-3102WS_fw_v1.00.17.imag"];
    imag.extend(args.iter().map(String::as_str));
    let said = succeeded(&bench.tool.run(&imag).await);
    assert!(said.contains("needs the .zip"), "{said}");
    // As JSON.
    let args = bench.with_file(&["--json", "firmware", "check"], &[]);
    let found: Value = serde_json::from_str(&bench.tool.ok(&args).await).unwrap();
    assert_eq!(found["good"], true);
    assert_eq!(found["file"]["version"], "1.00.17");
    assert_eq!(found["file"]["kernel"]["name"], "IMG-1.00.17");
    let said = failed(&bench.tool.run(&["firmware", "check", "missing.zip"]).await);
    assert!(said.contains("cannot read"), "{said}");
    let said = failed(
        &bench
            .tool
            .run(&["firmware", "check", "fw.zip", "--accept", "x"])
            .await,
    );
    assert!(said.contains("not a SHA-256"), "{said}");
}

#[tokio::test]
async fn bad_files_are_told() {
    let bench = Bench::new().await;
    let mut boot_loader = bench.firmware.clone();
    boot_loader
        .members
        .push(Member::new("930X_u-boot_rescue.bin", b"x"));
    let mut other = bench.firmware.clone();
    other.member_mut("supportlist.txt").contents = b"TL2-F7120 MagicNumber 0x60521003".to_vec();
    for (name, firmware, text) in [
        ("boot.zip", boot_loader, "boot loader"),
        ("other.zip", other, "list of models"),
    ] {
        let args = bench.write(name, &firmware);
        let mut args: Vec<_> = args.iter().map(String::as_str).collect();
        args.splice(0..0, ["firmware", "check"]);
        let said = failed(&bench.tool.run(&args).await);
        assert!(said.contains(text), "{said}");
        args[1] = "install";
        args.extend(CONSENT.iter().chain(&ON_SWITCH));
        let said = failed(&bench.tool.run(&args).await);
        assert!(
            said.contains(text) && said.contains("nothing was sent"),
            "{said}"
        );
    }
    let wrong = "0000000000000000000000000000000000000000";
    let said = failed(
        &bench
            .tool
            .run(&["firmware", "check", "fw.zip", "--sha1", wrong])
            .await,
    );
    assert!(said.contains("NOT AS GIVEN"), "{said}");
    assert!(bench.sent().is_empty());
    // Compared with the switch, the same file is one that is not needed.
    bench.tool.fake.state().firmware.version = "v1.00.17".to_owned();
    let args = bench.with_file(&["firmware", "check"], &["--with-switch"]);
    let said = failed(&bench.tool.run(&args).await);
    assert!(said.contains("already runs version 1.00.17"), "{said}");
    // As it says.
    assert!(said.contains("--same-version allows that"), "{said}");
    let said = bench
        .tool
        .ok(&[&args[..], &["--same-version"]].concat())
        .await;
    assert!(said.contains("Nothing speaks against this file"), "{said}");
    assert!(bench.sent().is_empty());
}

/// The first switch is the default, and the wrong one to try something on.
#[tokio::test]
async fn it_has_to_be_said_which_switch_is_meant() {
    let bench = Bench::new().await;
    let install = bench.with_file(&["firmware", "install"], &CONSENT);
    for args in [
        &install[..],
        &["firmware", "activate", "2", "--yes", "--i-know"],
        // What these say could be taken for what the other one says.
        &["firmware", "watch"],
        &["firmware", "verify"],
    ] {
        let said = failed(&bench.tool.run(args).await);
        assert!(said.contains("which switch"), "{said}");
    }
    assert!(bench.tool.fake.state().received.is_empty());
}

/// What is printed can be done as it is, and is then about the same switch.
#[tokio::test]
async fn commands_to_go_on_with_name_the_switch() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    bench.prepare("switch2").await;
    let said = succeeded(&tool.run(&bench.second_installation()).await);
    for command in [
        "`firmware activate 2 --yes --i-know -s switch2`",
        "`restart --yes -s switch2`",
        "`firmware verify -s switch2`",
    ] {
        assert!(said.contains(command), "{command}: {said}");
    }
    // The first one is not restarted by mistake.
    let said = failed(&tool.run(&["restart", "--yes"]).await);
    assert!(said.contains("--switch-key switch2"), "{said}");
    let args = ["firmware", "activate", "2", "--yes", "--i-know"];
    let said = tool.ok(&[&["-s", "switch2"], &args[..]].concat()).await;
    for command in [
        "`restart --yes -s switch2`",
        "`flash status -s switch2`",
        "`firmware verify -s switch2`",
        "`firmware activate 1 --yes --i-know -s switch2`",
    ] {
        assert!(said.contains(command), "{command}: {said}");
    }
    failed(&tool.run(&["restart", "--yes"]).await);
    assert!(bench.sent().is_empty());
    // As it was printed.
    tool.ok(&["restart", "--yes", "-s", "switch2"]).await;
    let said = tool.ok(&["firmware", "verify", "-s", "switch2"]).await;
    assert!(
        said.contains("`firmware activate 1 --yes --i-know -s switch2`"),
        "{said}"
    );
    assert!(bench.sent().is_empty());
    // Once it did, or if it is said, it can be.
    tool.ok(&["restart", "--yes"]).await;
    assert_eq!(bench.sent().len(), 1);
    // Nowhere is one without it.
    let bench = Bench::new().await;
    let tool = &bench.tool;
    let mut said = vec![text(&bench.install(&["--dry-run"]).await)];
    let plan = bench.with_file(&["firmware", "install"], &["--dry-run"]);
    said.push(tool.ok(&plan).await);
    bench.tool.fake.state().firmware.ends = Ends::Says("Download Fail");
    said.push(failed(&bench.install(&[]).await));
    for args in [
        &["firmware", "status"][..],
        &["firmware", "activate", "1"],
        &["-s", "switch", "firmware", "verify"],
        &["firmware", "activate", "2", "--dry-run"],
    ] {
        said.push(text(&tool.run(args).await));
    }
    for said in said {
        for part in said.split('`').skip(1).step_by(2) {
            let names = part.contains(" -s switch") || part == "firmware activate";
            assert!(names, "{part}: {said}");
        }
    }
}

/// All other tests look whether what they print can be copied. Here, it is done.
#[tokio::test]
async fn commands_that_are_copied_do_what_is_meant() {
    let mut bench = Bench::new().await;
    let tool = &bench.tool;
    bench.firmware = Firmware::version("1.00.16");
    bench.file = bench.write("fw.zip", &bench.firmware);
    succeeded(&bench.install(&["--same-version"]).await);
    succeeded(&bench.activate("2").await);
    tool.ok(&["restart", "--yes"]).await;
    bench.let_pass("switch", 3600);
    let said = tool.ok(&["-s", "switch", "firmware", "verify"]).await;
    let line = said.lines().find(|line| line.contains("For certainty"));
    let commands = commands(line.unwrap());
    assert_eq!(commands.len(), 2, "{said}");
    for command in commands {
        let args: Vec<_> = command.split(' ').collect();
        tool.ok(&args).await;
    }
    let state = tool.fake.state();
    assert_eq!((state.firmware.active, state.firmware.running), (1, 1));
}

/// It is printed right below what is wrong, so that somebody in trouble copies it.
#[tokio::test]
async fn what_never_started_is_not_called_the_way_back() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    let verify = ["-s", "switch", "firmware", "verify"];
    for installed in [false, true] {
        if installed {
            succeeded(&bench.install(&[]).await);
            tool.ok(&["restart", "--yes"]).await;
            bench.let_pass("switch", 3600);
        }
        let contact = |contact: &str| {
            let mut state = tool.fake.state();
            state.set("/system/settings", "", "systemContact", json!(contact));
        };
        contact("x");
        let said = failed(&tool.run(&verify).await);
        assert!(!said.contains("way back:"), "{said}");
        assert!(said.contains("2 was never seen to start"), "{said}");
        contact("Default Contact");
    }
    // Nor is another one than before for somebody who chose what was chosen.
    let said = succeeded(&bench.activate("1").await);
    assert!(
        said.contains("already") && !said.contains("activate 2"),
        "{said}"
    );
}

/// What was written waits for a good moment to be started.
#[tokio::test]
async fn settings_can_be_saved_after_a_power_cut_before_the_first_start() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    succeeded(&bench.install(&[]).await);
    bench.let_pass("switch", 20 * 86400);
    tool.fake.state().power_cycle();
    bench.let_pass("switch", 3 * 3600);
    tool.ok(&["set", "system", "systemContact=mine", "--yes"])
        .await;
    let verify = ["-s", "switch", "firmware", "verify"];
    let said = failed(&tool.run(&verify).await);
    let save = commands(&said)
        .into_iter()
        .find(|command| command.starts_with("flash save"));
    let save: Vec<_> = save.unwrap().split(' ').collect();
    tool.ok(&save).await;
    tool.ok(&verify).await;
    tool.ok(&["restart", "--yes"]).await;
    let contact = tool
        .fake
        .state()
        .get("/system/settings", "", "systemContact");
    assert_eq!(contact, "mine");
}

/// As with a full disk. Nothing has to be remembered for these.
#[cfg(unix)]
#[tokio::test]
async fn a_memory_that_cannot_be_written_stops_nothing_that_needs_none() {
    use std::os::unix::fs::PermissionsExt;
    let bench = Bench::new().await;
    let tool = &bench.tool;
    tool.ok(&["health"]).await;
    bench.let_pass("switch", 3600);
    let allow = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        let directory = tool.path("state/trendnet-teg3102ws-config");
        std::fs::set_permissions(directory, mode).unwrap();
    };
    allow(0o500);
    let health = tool.run(&["health"]).await;
    let mut outputs = Vec::new();
    for args in [
        &["clear-counters", "1", "--yes"][..],
        &["flash", "save", "--yes"],
        &["-s", "switch", "restart", "--yes"],
        &["health"],
    ] {
        outputs.push((args, tool.run(args).await));
    }
    let chosen = bench.activate("2").await;
    allow(0o700);
    let said = failed_with(&health, 3);
    assert_eq!(said.matches("PROBLEM").count(), 1, "{said}");
    for (args, output) in outputs {
        let health = args == ["health"];
        assert!(output.status.success() || health, "{args:?}: {output:?}");
    }
    let said = failed(&chosen);
    assert!(said.contains("cannot use the file"), "{said}");
}

/// Not with one of the two, either.
#[tokio::test]
async fn nothing_is_written_without_consent() {
    let bench = Bench::new().await;
    for (consent, code) in [
        (&[][..], 1),
        (&["--yes"], 1),
        (&["--i-know"], 1),
        (&["--dry-run"], 0),
        (&["--dry-run", "--i-know"], 0),
        (&["--upload-only"], 1),
        (&["--upload-only", "--yes"], 1),
    ] {
        for json in [&[][..], &["--json"]] {
            let args = bench.with_file(&["firmware", "install"], &[consent, json].concat());
            let output = bench.tool.run(&args).await;
            assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
            let said = text(&output);
            assert!(said.contains("switch"), "{said}");
            assert!(
                code == 0 || said.contains("--yes and --i-know"),
                "{consent:?}: {said}"
            );
            assert!(said.contains(SWITCH_MAC), "{said}");
            let state = bench.tool.fake.state();
            assert!(state.changes().is_empty(), "{:?}", state.change_lines());
            assert!(state.firmware.is_clean());
        }
    }
    assert!(!bench.tool.path("firmware-backup").exists());
    let args = bench.with_file(&["firmware", "install"], &["--dry-run"]);
    let said = bench.tool.ok(&args).await;
    for text in [
        "This writes version 1.00.17 to partition 2",
        "IMG-1.00.16",
        "is lost",
        "not restarted",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    // A plan that is not possible is a failure in any case.
    bench.tool.fake.state().firmware.hardware = "v2.0R".to_owned();
    let said = failed(&bench.tool.run(&args).await);
    assert!(said.contains("THIS IS NOT POSSIBLE"), "{said}");
    assert!(said.contains("v2.0R"), "{said}");
}

/// The whole way, as a person would go it.
#[tokio::test]
async fn firmware_is_installed_started_and_taken_back() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    let said = tool.ok(&["firmware", "status"]).await;
    for text in [
        "runs: v1.00.16 on TEG-3102WS v1.0R",
        "partition 1: IMG-1.00.16, 20754097 bytes, made 2026/4/8_11:36 (active",
        "Partition 1 runs",
        "An installation would write partition 2",
        "first 100 bytes",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let said = succeeded(&bench.install(&[]).await);
    for text in [
        "Stored the flash",
        "uploading",
        "WRITING PARTITION 2",
        "SIGTERM",
        "the switch says: Image Writing, not finished",
        "the switch says: None, finished",
        "firmware activate 2 --yes --i-know",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let said = tool.ok(&["firmware", "status"]).await;
    for text in [
        "wrote version 1.00.17 to partition 2. the switch says that it was written",
        "cannot be told which partition runs: partition 2 was written",
        "An installation is not possible now",
        "writing: the switch says \"None, finished\"",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let said = succeeded(&bench.activate("2").await);
    assert!(
        said.contains("Nothing restarted") && said.contains("firmware activate 1"),
        "{said}"
    );
    assert_eq!(tool.fake.state().firmware.running, 1);
    let verify = ["-s", "switch", "firmware", "verify"];
    let said = failed(&tool.run(&verify).await);
    assert!(said.contains("chosen since the last start") || said.contains("written since"));
    let said = failed(&tool.run(&["restart"]).await);
    assert!(
        said.contains("WOULD START PARTITION 2: IMG-1.00.17"),
        "{said}"
    );
    tool.ok(&["restart", "--yes"]).await;
    assert_eq!(tool.fake.state().firmware.version, "v1.00.17");
    let said = tool.ok(&verify).await;
    for text in [
        "runs: v1.00.17",
        "All is good",
        "firmware activate 1 --yes --i-know",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let said = tool.ok(&["firmware", "status"]).await;
    assert!(
        said.contains("found all to be good with version 1.00.17"),
        "{said}"
    );
    // And back.
    succeeded(&bench.activate("1").await);
    tool.ok(&["restart", "--yes"]).await;
    assert_eq!(tool.fake.state().firmware.version, "v1.00.16");
    tool.ok(&verify).await;
    {
        let state = tool.fake.state();
        assert!(state.firmware.harm.is_empty(), "{:?}", state.firmware.harm);
        assert!(!state.erased && state.running == state.saved);
    }
    // The other switch was left alone, and has to wait for two days.
    assert!(tool.second.state().changes().is_empty());
    let args = bench.with_file(&["-s", "switch2", "firmware", "install"], &CONSENT);
    tool.ok(&["-s", "switch2", "flash", "save", "--yes"]).await;
    let said = failed(&tool.run(&args).await);
    assert!(said.contains("switch got firmware 0 hours ago"), "{said}");
    assert!(tool.second.state().firmware.uploads.is_empty());
}

#[tokio::test]
async fn backups_are_stored_first_and_are_private() {
    let bench = Bench::new().await;
    succeeded(&bench.install(&[]).await);
    let directory = bench.tool.path("firmware-backup");
    let kept: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let [kept] = &kept[..] else {
        panic!("{kept:?}");
    };
    let name = kept.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("switch-20") && name.ends_with('Z'),
        "{name}"
    );
    let settings = kept.join("settings.json");
    for name in ["flash.bin", "settings.json", "firmware.json"] {
        let path = kept.join(name);
        assert!(std::fs::metadata(&path).unwrap().len() > 100, "{name}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&path), mode(kept)), (0o600, 0o700));
        }
    }
    // The settings can be used like others.
    bench
        .tool
        .ok(&["settings", "diff", settings.to_str().unwrap()])
        .await;
    bench.tool.ok(&["restart", "--yes"]).await;
    let args = [
        "-s",
        "switch",
        "firmware",
        "verify",
        "--settings",
        settings.to_str().unwrap(),
    ];
    bench.tool.run(&args).await;

    // A place that is taken, or where nothing can be stored.
    let bench = Bench::new().await;
    std::fs::create_dir(bench.tool.path("taken")).unwrap();
    for place in ["taken", "network.json", "network.json/x"] {
        let said = failed(&bench.install(&["--backup", place]).await);
        assert!(said.contains("the backup could not be stored"), "{said}");
        assert_eq!(bench.sent(), ["GET /api/system/config/backup"]);
        bench.tool.fake.state().received.clear();
    }
    succeeded(&bench.install(&["--backup", "sub/mine"]).await);
    assert!(bench.tool.path("sub/mine/flash.bin").exists());
}

#[tokio::test]
async fn uploads_can_be_tried() {
    let bench = Bench::new().await;
    let said = succeeded(&bench.install(&["--upload-only"]).await);
    assert!(said.contains("Nothing was written"), "{said}");
    assert!(!said.contains("SIGTERM"), "{said}");
    let state = bench.tool.fake.state();
    assert!(state.firmware.is_clean() && state.firmware.written.is_empty());
    assert_eq!(state.firmware.uploads.len(), 1);
}

/// A script would go on.
#[tokio::test]
async fn a_trial_that_leaves_something_fails_the_command() {
    let bench = Bench::new().await;
    bench.tool.fake.state().firmware.keeps_files = true;
    let said = failed(&bench.install(&["--upload-only"]).await);
    assert!(said.contains("MAY STILL HAVE THE FILE"), "{said}");
    assert!(said.contains("`firmware watch -s switch`"), "{said}");
}

/// Two switches with the same version in both partitions, a clock that somebody set, and a tool that never restarted them.
/// In the order of the README, with days in between.
#[tokio::test]
async fn the_documented_order_can_be_followed_to_its_end() {
    let mut bench = Bench {
        tool: Tool::new().await,
        firmware: Firmware::default(),
        file: Vec::new(),
    };
    bench.file = bench.write("fw.zip", &bench.firmware);
    let tool = &bench.tool;
    let check = bench.with_file(&["firmware", "check"], &[]);
    tool.ok(&check).await;
    for key in ["switch", "switch2"] {
        let on = |command: &[&'static str]| [&["-s", key][..], command].concat();
        tool.ok(&on(&["clock", "set", "--yes"])).await;
        tool.ok(&on(&["flash", "save", "--yes", "--compare"])).await;
        bench.let_pass(key, 100 * 86400);
    }
    for key in ["switch2", "switch"] {
        let on = |command: &[&'static str]| [&["-s", key][..], command].concat();
        let install = |more: &[&str]| -> Vec<String> {
            let args = bench.with_file(&["-s", key, "firmware", "install"], more);
            args.into_iter().map(str::to_owned).collect()
        };
        tool.ok(&on(&["flash", "save", "--yes", "--compare"])).await;
        let settings = tool.path(&format!("before-{key}.json"));
        tool.ok(&["-s", key, "settings", "save", settings.to_str().unwrap()])
            .await;
        tool.ok(&on(&["health"])).await;
        let said = tool.ok(&on(&["firmware", "status"])).await;
        assert!(
            said.contains(&format!("`restart --yes -s {key}`")),
            "{said}"
        );
        failed(&tool.run(&install(&["--dry-run"])).await);
        tool.ok(&on(&["restart", "--yes"])).await;
        bench.let_all_pass(3600);
        tool.ok(&on(&["firmware", "verify"])).await;
        let said = tool.ok(&install(&["--dry-run"])).await;
        assert!(said.contains("to partition 2"), "{said}");
        tool.ok(&install(&["--upload-only", "--yes", "--i-know"]))
            .await;
        let backup = tool.path(&format!("backup-{key}"));
        tool.ok(&install(
            &[&CONSENT[..], &["--backup", backup.to_str().unwrap()]].concat(),
        ))
        .await;
        tool.ok(&on(&["firmware", "activate", "2", "--yes", "--i-know"]))
            .await;
        tool.ok(&on(&["flash", "status"])).await;
        tool.ok(&on(&["restart", "--yes"])).await;
        let said = tool.ok(&on(&["firmware", "verify"])).await;
        assert!(said.contains("All is good"), "{said}");
        tool.ok(&on(&["flash", "save", "--yes"])).await;
        for _ in 0..3 {
            bench.let_all_pass(86400);
            tool.ok(&on(&["health"])).await;
            tool.ok(&on(&["logs"])).await;
        }
        let said = tool.ok(&on(&["firmware", "verify"])).await;
        assert!(said.contains("runs: v1.00.17"), "{said}");
        tool.ok(&on(&["flash", "save", "--yes", "--compare"])).await;
    }
    // The next version goes to where the old one was.
    let newer = bench.write("newer.zip", &Firmware::version("1.00.18"));
    let plan = ["-s", "switch2", "firmware", "install", "--dry-run"];
    let newer = newer.iter().map(String::as_str);
    let said = tool
        .ok(&plan.into_iter().chain(newer).collect::<Vec<_>>())
        .await;
    assert!(
        said.contains("This writes version 1.00.18 to partition 1"),
        "{said}"
    );
    bench.unharmed();
    for key in ["switch", "switch2"] {
        let state = bench.switch(key).state();
        assert_eq!(state.firmware.version, "v1.00.17");
        assert_eq!(state.firmware.shown[0], Shown::version("1.00.16"));
    }
}

/// The steps with which all of this was tried on a real switch, with the version that it runs.
#[tokio::test]
async fn the_documented_trials_can_be_made() {
    let mut bench = Bench::new().await;
    bench.firmware = Firmware::version("1.00.16");
    bench.file = bench.write("fw.zip", &bench.firmware);
    let tool = &bench.tool;
    let check = bench.with_file(&["firmware", "check"], &["--with-switch", "--same-version"]);
    tool.ok(&check).await;
    succeeded(&bench.install(&["--upload-only", "--same-version"]).await);
    let write = ["--same-version", "--backup", "backup"];
    succeeded(&bench.install(&write).await);
    let verify = ["-s", "switch", "firmware", "verify"];
    let restart = ["-s", "switch", "restart", "--yes"];
    succeeded(&bench.activate("2").await);
    tool.ok(&restart).await;
    bench.let_pass("switch", 3600);
    let said = tool.ok(&verify).await;
    assert!(said.contains("WHICH PARTITION RUNS IS NOT KNOWN"), "{said}");
    failed(&bench.install(&write).await);
    succeeded(&bench.activate("1").await);
    tool.ok(&restart).await;
    bench.let_pass("switch", 4 * 86400);
    let said = tool.ok(&verify).await;
    assert!(said.contains("All is good"), "{said}");
    let write = ["--same-version", "--backup", "another-backup"];
    succeeded(&bench.install(&write).await);
    bench.unharmed();
}

/// Where only a person can know, and has to say so.
#[tokio::test]
async fn somebody_can_say_what_starts() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.finish = true;
    let trust = ["firmware", "trust", "1"];
    // Not before it restarted, which can be because of that.
    let said = failed(&tool.run(&[&trust[..], &["--dry-run"]].concat()).await);
    assert!(said.contains("THIS IS NOT POSSIBLE"), "{said}");
    assert!(said.contains("did not restart"), "{said}");
    let said = tool.fails(&["-s", "switch", "firmware", "verify"]).await;
    assert!(said.contains("somebody else wrote firmware"), "{said}");
    let said = tool.ok(&["health"]).await;
    assert!(said.contains("somebody else wrote firmware"), "{said}");
    tool.ok(&["restart", "--yes"]).await;
    bench.let_pass("switch", 3600);
    let said = tool.ok(&["firmware", "status"]).await;
    assert!(
        said.contains("`firmware trust 1 --yes --i-know -s switch`"),
        "{said}"
    );
    for (more, code) in [
        (&["--dry-run"][..], 0),
        (&["--dry-run", "--json"], 0),
        (&[], 1),
        (&["--yes"], 1),
        (&["--i-know"], 1),
    ] {
        let output = tool.run(&[&trust[..], more].concat()).await;
        assert_eq!(output.status.code(), Some(code), "{more:?}: {output:?}");
        assert!(text(&output).contains("CANNOT KNOW THAT"), "{output:?}");
        assert_eq!(bench.memory().trusted, None);
    }
    let said = failed(&tool.run(&[&trust[..], &CONSENT].concat()).await);
    assert!(said.contains("which switch"), "{said}");
    let said = tool
        .fails(&[
            "-s", "switch", "firmware", "trust", "2", "--yes", "--i-know",
        ])
        .await;
    assert!(said.contains("not the active one"), "{said}");
    // As it was printed.
    let said = tool.ok(&[&trust[..], &CONSENT, &ON_SWITCH].concat()).await;
    assert!(said.contains("`restart --yes -s switch`"), "{said}");
    let plan = bench.with_file(&["firmware", "install"], &["--dry-run"]);
    failed(&tool.run(&plan).await);
    tool.ok(&["restart", "--yes"]).await;
    bench.let_pass("switch", 3600);
    let said = tool.ok(&["firmware", "status"]).await;
    assert!(
        said.contains("takes partition 1 for one that starts"),
        "{said}"
    );
    succeeded(&bench.install(&[]).await);
    bench.unharmed();
}

/// Also by somebody who did not see what the first run said.
#[tokio::test]
async fn danger_is_told_first() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.writes_both = true;
    let said = failed(&bench.install(&[]).await);
    assert!(said.contains("PARTITION 1 CHANGED"), "{said}");
    let mut all = vec![tool.ok(&["firmware", "status"]).await];
    assert!(
        all[0].contains("DO NOT RESTART THE SWITCH, AND DO NOT PULL ITS PLUG"),
        "{}",
        all[0]
    );
    let output = tool.run(&["health"]).await;
    assert_eq!(output.status.code(), Some(3));
    all.push(text(&output));
    for args in [
        &["-s", "switch", "firmware", "verify"][..],
        &["restart"],
        &["restart", "--yes"],
        &["firmware", "activate", "1", "--dry-run"],
        &bench.with_file(&["firmware", "install"], &["--dry-run"]),
        &["cable-test", "3", "--yes", "--i-know"],
    ] {
        all.push(failed(&tool.run(args).await));
    }
    for said in all {
        assert!(said.contains("neither is known to start"), "{said}");
        for advice in [
            "`restart --yes",
            "Restart it first",
            "Restart the switch",
            "way back:",
            "Restarting",
        ] {
            assert!(!said.contains(advice), "{advice}: {said}");
        }
    }
    let is_risky = |line: &String| line.contains("system/reboot") || line.contains("cablediag");
    assert!(!bench.sent().iter().any(is_risky));
}

/// With what helps, as it can be copied.
#[tokio::test]
async fn a_damaged_memory_is_told_once() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    let path = bench.store("switch").firmware_path(bench.mac("switch"));
    std::fs::write(&path, "{").unwrap();
    for args in [
        &["firmware", "status"][..],
        &["-s", "switch", "firmware", "verify"],
        &["health"],
        &["status"],
    ] {
        let said = text(&tool.run(args).await);
        assert_eq!(said.matches("is damaged").count(), 1, "{args:?}: {said}");
        let command = "`firmware trust 1 --yes --i-know -s switch`, or 2";
        assert!(said.contains(command), "{args:?}: {said}");
    }
    tool.ok(&[&["firmware", "trust", "1"][..], &CONSENT, &ON_SWITCH].concat())
        .await;
    tool.ok(&["firmware", "status"]).await;
}

/// Somebody chose it on the web page, or the switch could not start from it.
#[tokio::test]
async fn both_ways_on_are_told_if_another_version_runs_than_the_active_one() {
    for activates in [false, true] {
        let bench = Bench::new().await;
        let tool = &bench.tool;
        succeeded(&bench.install(&[]).await);
        tool.ok(&["restart", "--yes"]).await;
        tool.fake.state().firmware.active = 2;
        let said = tool.ok(&["firmware", "status"]).await;
        let line = said.lines().find(|line| line.contains("cannot be told"));
        let commands = commands(line.unwrap());
        let [activate, restart] = commands[..] else {
            panic!("{said}");
        };
        assert_eq!(restart, "restart --yes -s switch");
        assert_eq!(activate, "firmware activate 1 --yes --i-know -s switch");
        if activates {
            tool.ok(&activate.split(' ').collect::<Vec<_>>()).await;
        }
        tool.ok(&restart.split(' ').collect::<Vec<_>>()).await;
        tool.ok(&["-s", "switch", "firmware", "verify"]).await;
        let running = tool.fake.state().firmware.running;
        assert_eq!(running, if activates { 1 } else { 2 });
    }
}

/// Which switch is meant only has to be said then.
#[tokio::test]
async fn restarts_do_not_depend_on_the_other_switch() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    let store = bench.store("switch2");
    let mac = bench.mac("switch2");
    tool.ok(&["-s", "switch2", "flash", "save", "--yes"]).await;
    for path in [store.path().to_owned(), store.firmware_path(mac)] {
        std::fs::write(&path, "{").unwrap();
        let said = tool.fails(&["restart", "--yes"]).await;
        assert!(said.contains("which switch"), "{said}");
        assert!(said.contains("--switch-key switch2, or switch"), "{said}");
        tool.ok(&["-s", "switch", "restart", "--yes"]).await;
        std::fs::remove_file(&path).unwrap();
        tool.ok(&["restart", "--yes"]).await;
    }
    // Not a switch.
    let config = std::fs::read(tool.path("network.json")).unwrap();
    let mut config: Value = serde_json::from_slice(&config).unwrap();
    config["switch_notes"] = json!({"where": "in the cellar"});
    std::fs::write(tool.path("network.json"), config.to_string()).unwrap();
    tool.ok(&["restart", "--yes"]).await;
    bench.let_pass("switch", 100_000);
    succeeded(&bench.install(&[]).await);
}

/// The second switch takes the place of the first one, for example.
#[tokio::test]
async fn switches_can_be_called_something_else() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.moves_active = true;
    tool.fake.state().firmware.ends = Ends::FinishesAs("Image Write Fail");
    failed(&bench.install(&[]).await);
    let config = std::fs::read(tool.path("network.json")).unwrap();
    let mut config: Value = serde_json::from_slice(&config).unwrap();
    let old = config["switch"].clone();
    config["switch"] = config["switch2"].clone();
    config["switch2"] = old;
    std::fs::write(tool.path("network.json"), config.to_string()).unwrap();
    tool.ok(&["--new-switch", "status"]).await;
    let said = tool
        .fails(&["--new-switch", "-s", "switch2", "restart", "--yes"])
        .await;
    assert!(said.contains("did not end well"), "{said}");
    // The other one can be restarted, and may not get firmware so soon.
    let said = tool.fails(&["restart", "--yes"]).await;
    assert!(said.contains("which switch"), "{said}");
    tool.ok(&["-s", "switch", "restart", "--yes"]).await;
    let plan = bench.with_file(&["firmware", "install"], &["--dry-run"]);
    let said = failed(&tool.run(&plan).await);
    assert!(said.contains("switch2 got firmware 0 hours ago"), "{said}");
}

#[tokio::test]
async fn a_partition_that_is_chosen_by_itself_is_told() {
    let bench = Bench::new().await;
    bench.tool.fake.state().firmware.moves_active = true;
    let output = bench.install(&["--json"]).await;
    let said = failed(&output);
    assert!(
        said.contains("ALSO CHOSE PARTITION 2") && said.contains("firmware activate 1"),
        "{said}"
    );
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["installed"]["active_moved_to"], 2);
    assert_eq!(value["installed"]["written"], true);
}

/// Signals before the write cancel it, and none does after that.
#[cfg(unix)]
#[tokio::test]
async fn signals_have_no_effect_on_a_write() {
    for name in ["-INT", "-TERM", "-HUP"] {
        let bench = Bench::new().await;
        bench.tool.fake.state().firmware.upload_hangs_after = Some(500);
        let args = bench.installation();
        let child = bench
            .tool
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        bench
            .until(|state| state.firmware.uploading.is_some())
            .await;
        signal(&child, name).await;
        let said = failed(&child.wait_with_output().await.unwrap());
        assert!(said.contains("no firmware was written"), "{name}: {said}");
        {
            let state = bench.tool.fake.state();
            assert!(state.firmware.is_clean(), "{name}");
            assert!(!state.firmware.ended_uncancelled, "{name}");
            assert_eq!(
                state.change_lines()[1],
                "POST /cgi-bin/data.cgi?cancel_proc"
            );
        }

        let bench = Bench::new().await;
        bench.tool.fake.state().firmware.write_time = Duration::from_millis(600);
        let args = bench.installation();
        let mut child = bench
            .tool
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        bench.until_writing().await;
        // Nobody reads the output any more, either.
        if name == "-HUP" {
            drop(child.stdout.take());
            drop(child.stderr.take());
        }
        for _ in 0..3 {
            signal(&child, name).await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        assert!(
            name == "-HUP" || text(&output).contains("told to stop, but"),
            "{output:?}"
        );
        assert_eq!(bench.memory().written.unwrap().end, Some(WriteEnd::Good));
    }
}

/// SIGKILL cannot be caught, nor can a power cut of this computer.
#[cfg(unix)]
#[tokio::test]
async fn a_write_whose_run_is_killed_blocks_everything() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.write_time = Duration::from_secs(600);
    let args = bench.installation();
    let mut child = tool
        .command(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    bench.until_writing().await;
    let refused = [
        &["set", "system", "systemContact=x", "--yes"][..],
        &["flash", "save", "--yes"],
        &["flash", "backup", "flash.bin", "--yes"],
        &["restart", "--yes"],
        &["clear-counters", "--yes"],
        &["cable-test", "3", "--yes", "--i-know"],
        &["clock", "set", "--yes"],
        &["address", "set", "127.0.0.2/8", "--yes"],
        &["unfinished", "accept", "--yes"],
        &[
            "-s", "switch", "firmware", "activate", "2", "--yes", "--i-know",
        ],
        &["ping", "192.0.2.9"],
        &args,
    ];
    // While the run is there, it has the lock, or the note of what it does.
    for args in refused {
        // This has nothing to do, so it does not get that far.
        if args[0] == "unfinished" {
            continue;
        }
        let said = failed(&tool.run(args).await);
        assert!(
            said.contains("another run") || said.contains("firmware may be being written"),
            "{args:?}: {said}"
        );
    }
    let said = tool.ok(&["firmware", "status"]).await;
    assert!(said.contains("ANOTHER RUN IS WRITING FIRMWARE"), "{said}");
    let watch = ["-s", "switch", "firmware", "watch"];
    let said = failed(&tool.run(&watch).await);
    assert!(said.contains("another run"), "{said}");
    signal(&child, "-KILL").await;
    child.wait().await.unwrap();
    assert!(bench.memory().writing.is_some());
    let sent = bench.sent();
    for args in refused {
        if args[0] == "unfinished" {
            continue;
        }
        let said = failed(&tool.run(args).await);
        assert!(
            said.contains("firmware may be being written"),
            "{args:?}: {said}"
        );
    }
    // Forgetting the switch does not help, as it still is the same one.
    let said = failed(&tool.run(&["restart", "--yes", "--new-switch"]).await);
    assert!(said.contains("`firmware watch -s switch`"), "{said}");
    let said = failed(&tool.run(&["-s", "switch", "firmware", "verify"]).await);
    assert!(said.contains("may be being written"), "{said}");
    let said = tool.ok(&["firmware", "status"]).await;
    assert!(said.contains("NOBODY SEES THE END"), "{said}");
    assert_eq!(tool.run(&["health"]).await.status.code(), Some(3));
    assert_eq!(bench.sent(), sent);
    // The other switch is free, but does not get firmware now.
    tool.ok(&["-s", "switch2", "flash", "save", "--yes"]).await;
    let args = bench.with_file(&["-s", "switch2", "firmware", "install"], &CONSENT);
    let said = failed(&tool.run(&args).await);
    assert!(
        said.contains("may be being written to partition 2 of switch"),
        "{said}"
    );
    // Somebody sees the end.
    tool.fake.state().firmware.write_time = Duration::ZERO;
    let said = tool.ok(&watch).await;
    assert!(
        said.contains("says that it wrote version 1.00.17"),
        "{said}"
    );
    tool.ok(&["flash", "save", "--yes"]).await;
    let said = tool.ok(&watch).await;
    assert!(said.contains("does not remember a write"), "{said}");
    let state = tool.fake.state();
    assert!(state.firmware.harm.is_empty(), "{:?}", state.firmware.harm);
    assert_eq!(state.firmware.written.len(), 1);
}

/// Another account does not have the memory, but the switch tells.
#[cfg(unix)]
#[tokio::test]
async fn others_do_not_restart_a_switch_that_says_that_it_writes() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.write_time = Duration::from_secs(600);
    let args = bench.installation();
    let mut child = tool
        .command(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    bench.until_writing().await;
    let other = async |args: &[&str]| {
        tool.command(args)
            .env("XDG_STATE_HOME", tool.path("another"))
            .output()
            .await
            .unwrap()
    };
    let said = failed(&other(&["restart", "--yes"]).await);
    assert!(said.contains("another run"), "{said}");
    signal(&child, "-KILL").await;
    child.wait().await.unwrap();
    for args in [&["restart", "--yes"][..], &["flash", "save", "--yes"]] {
        let said = failed(&other(args).await);
        assert!(said.contains("is writing firmware"), "{said}");
        assert!(said.contains("`firmware watch -s switch`"), "{said}");
    }
    assert!(tool.fake.state().firmware.harm.is_empty());
    // They can wait for the end as well, and do not take it for a good one.
    let watch = ["-s", "switch", "firmware", "watch"];
    tool.fake.state().firmware.write_time = Duration::ZERO;
    let seen = other(&watch).await;
    let said = text(&seen);
    assert!(said.contains("does not remember a write"), "{said}");
    {
        let mut state = tool.fake.state();
        state.firmware.status = "Image Writing".to_owned();
        state.received.clear();
    }
    let child = tool
        .command(&watch)
        .env("XDG_STATE_HOME", tool.path("another"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bench
        .until(|state| {
            let mut received = state.received.iter();
            received.any(|request| request.path.ends_with("upgrade_status"))
        })
        .await;
    tool.fake.state().firmware.status = "None".to_owned();
    let said = failed(&child.wait_with_output().await.unwrap());
    assert!(
        said.contains("is writing firmware: Image Writing"),
        "{said}"
    );
    assert!(said.contains("is not known"), "{said}");
}

#[tokio::test]
async fn failures_say_what_to_do() {
    let bench = Bench::new().await;
    bench.tool.fake.state().firmware.ends = Ends::Says("Download Fail");
    let said = failed(&bench.install(&[]).await);
    for text in [
        "Error: ",
        "Download Fail",
        "next start is from partition 1",
        "Do not choose partition 2",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let said = bench.tool.ok(&["firmware", "status"]).await;
    assert!(said.contains("the switch says that it failed"), "{said}");
    let said = failed(&bench.activate("2").await);
    assert!(said.contains("did not end well"), "{said}");
    // After a restart, what it shows is what is in the flash.
    bench.tool.fake.state().firmware.put(2, Shown::damaged());
    bench.tool.ok(&["restart", "--yes"]).await;
    let said = bench.tool.ok(&["firmware", "status"]).await;
    assert!(said.contains("partition 2: unknown, 0 bytes"), "{said}");
}

#[tokio::test]
async fn what_is_wrong_after_a_start_fails_the_command() {
    let bench = Bench::new().await;
    let verify = ["-s", "switch", "firmware", "verify"];
    bench.tool.ok(&verify).await;
    bench
        .tool
        .fake
        .state()
        .set("/system/settings", "", "systemContact", json!("x"));
    let said = failed(&bench.tool.run(&verify).await);
    assert!(
        said.contains("THIS IS WRONG") && said.contains("systemContact"),
        "{said}"
    );
    assert!(said.contains("Do not save to flash"), "{said}");
    let output = bench.tool.run(&[&["--json"], &verify[..]].concat()).await;
    assert_eq!(output.status.code(), Some(1));
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["good"], false);
    assert!(bench.sent().is_empty());
}

#[tokio::test]
async fn outputs_about_firmware_are_json_and_free_of_secrets() {
    let bench = Bench::new().await;
    let mut outputs = Vec::new();
    let check = bench.with_file(&["firmware", "check"], &["--with-switch"]);
    let plan = bench.with_file(&["firmware", "install"], &["--dry-run"]);
    let install = bench.installation();
    let commands = [
        &check[..],
        &["firmware", "status"],
        &plan,
        &install,
        &["-s", "switch", "firmware", "watch"],
        &["firmware", "activate", "2", "--dry-run"],
        &[
            "-s", "switch", "firmware", "activate", "2", "--yes", "--i-know",
        ],
        &["restart", "--yes"],
        &["-s", "switch", "firmware", "verify"],
        &["firmware", "status"],
    ];
    for args in commands {
        let output = bench.tool.run(&[&["--json"], args].concat()).await;
        let json = serde_json::from_slice::<Value>(&output.stdout);
        assert!(json.is_ok(), "{args:?}: {output:?}");
        outputs.push(text(&output));
    }
    for args in [
        &check[..],
        &["firmware", "status"],
        &["-s", "switch", "firmware", "verify"],
    ] {
        outputs.push(text(&bench.tool.run(args).await));
    }
    let memory = bench
        .tool
        .path("state/trendnet-teg3102ws-config/switch.json");
    outputs.push(std::fs::read_to_string(memory).unwrap());
    let kept = std::fs::read_dir(bench.tool.path("firmware-backup"))
        .unwrap()
        .next()
        .unwrap();
    for name in ["settings.json", "firmware.json"] {
        let path = kept.as_ref().unwrap().path().join(name);
        outputs.push(std::fs::read_to_string(path).unwrap());
    }
    for text in outputs {
        for secret in [PASSWORD, "made-up-token", SERIAL, CHECK_CODE, COMMUNITY] {
            assert!(!text.contains(secret), "{secret}: {text}");
        }
    }
    assert!(!bench.memory().is_empty());
}

#[tokio::test]
async fn a_switch_cannot_add_lines_about_firmware() {
    let bench = Bench::new().await;
    {
        let mut state = bench.tool.fake.state();
        state.firmware.put(
            2,
            Shown {
                version: "x\nFORGED".to_owned(),
                size: 1,
                created: "\u{1b}[2J".to_owned(),
            },
        );
        state.firmware.status = "y\nFORGED".to_owned();
        state.firmware.hardware = "z\nFORGED".to_owned();
    }
    let plan = bench.with_file(&["firmware", "install"], &[]);
    for args in [
        &["firmware", "status"][..],
        &["-s", "switch", "firmware", "verify"],
        &["firmware", "activate", "2"],
        &plan,
    ] {
        let said = text(&bench.tool.run(args).await);
        assert!(
            !said.lines().any(|line| line.starts_with("FORGED")),
            "{said}"
        );
        assert!(!said.contains('\u{1b}'), "{said}");
    }
}

/// Firmware of another switch at the same address is none of this one's.
#[tokio::test]
async fn another_switch_is_not_written() {
    let bench = Bench::new().await;
    bench.tool.fake.state().mac = OTHER_SWITCH_MAC.to_owned();
    let said = failed(&bench.install(&[]).await);
    assert!(said.contains("another switch"), "{said}");
    assert!(bench.sent().is_empty());
}

/// Devices and pipes have no size, and may have no end.
#[cfg(unix)]
#[tokio::test]
async fn files_without_an_end_are_not_read() {
    let bench = Bench::new().await;
    let pipe = bench.tool.path("pipe.imag");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    for file in ["/dev/zero", "pipe.imag", "."] {
        let check = ["firmware", "check", file];
        let output = tokio::time::timeout(Duration::from_secs(20), bench.tool.run(&check));
        let said = failed(&output.await.unwrap());
        assert!(said.contains("not a plain file"), "{file}: {said}");
    }
    let large = std::fs::File::create(bench.tool.path("large.imag")).unwrap();
    large.set_len(400_000_000).unwrap();
    let said = failed(&bench.tool.run(&["firmware", "check", "large.imag"]).await);
    assert!(said.contains("too large for firmware"), "{said}");
    large.set_len(50_000_000).unwrap();
    let said = failed(&bench.tool.run(&["firmware", "check", "large.imag"]).await);
    assert!(said.contains("the file has"), "{said}");
}

/// `--new-switch` is what the texts about another switch name.
#[tokio::test]
async fn the_same_switch_is_not_forgotten() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    succeeded(&bench.activate("2").await);
    failed(&bench.install(&[]).await);
    tool.ok(&["--new-switch", "status"]).await;
    tool.ok(&["flash", "save", "--yes"]).await;
    let said = failed(&bench.install(&[]).await);
    assert!(said.contains("chosen since the last start"), "{said}");
    bench.unharmed();
    // Nor is how the last write ended.
    let bench = Bench::new().await;
    bench.tool.fake.state().firmware.ends = Ends::Says("Download Fail");
    failed(&bench.install(&[]).await);
    bench.tool.ok(&["--new-switch", "status"]).await;
    let said = failed(&bench.activate("2").await);
    assert!(said.contains("did not end well"), "{said}");
}

/// What was done to one that is gone neither blocks its replacement, nor the other switch.
#[cfg(unix)]
#[tokio::test]
async fn a_switch_that_died_during_a_write_can_be_replaced() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    bench.prepare("switch2").await;
    tool.fake.state().firmware.write_time = Duration::from_secs(600);
    let args = bench.installation();
    let mut child = tool
        .command(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    bench.until_writing().await;
    signal(&child, "-KILL").await;
    child.wait().await.unwrap();
    {
        let mut state = tool.fake.state();
        state.mac = "02:00:00:00:00:77".to_owned();
        state.firmware = support::firmware::Firmware::new();
    }
    tool.ok(&["--new-switch", "status"]).await;
    let said = tool.ok(&["firmware", "status"]).await;
    assert!(!said.contains("BEING WRITTEN"), "{said}");
    let said = tool.ok(&["-s", "switch", "firmware", "watch"]).await;
    assert!(said.contains("does not remember a write"), "{said}");
    bench.prepare("switch").await;
    tool.ok(&["-s", "switch", "firmware", "verify"]).await;
    let plan = ["-s", "switch2", "firmware", "install"];
    let said = tool.ok(&bench.with_file(&plan, &["--dry-run"])).await;
    assert!(said.contains("This writes version 1.00.17"), "{said}");
    // Its copies may be of the same second as those of the one that died.
    succeeded(&bench.install(&["--backup", "another"]).await);
    bench.unharmed();
}

/// Also if an agent runs both commands at once.
#[tokio::test]
async fn both_switches_do_not_get_firmware_at_once() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    bench.prepare("switch2").await;
    for fake in [&tool.fake, &tool.second] {
        fake.state().firmware.write_time = Duration::from_millis(800);
    }
    let (one, second) = (bench.installation(), bench.second_installation());
    let (one, second) = tokio::join!(tool.run(&one), tool.run(&second));
    let written = [&tool.fake, &tool.second].map(|fake| fake.state().firmware.written.len());
    assert_eq!(written.iter().sum::<usize>(), 1, "{one:?} {second:?}");
    let refused = if one.status.success() { second } else { one };
    let said = failed(&refused);
    assert!(said.contains("another run of this tool installs"), "{said}");
}

/// From its start, and not from when it was written.
#[tokio::test]
async fn new_firmware_has_to_run_in_the_other_switch_for_two_days() {
    let bench = Bench::new().await;
    bench.prepare("switch2").await;
    succeeded(&bench.tool.run(&bench.second_installation()).await);
    bench.let_all_pass(50 * 3600);
    for command in [
        &["firmware", "activate", "2", "--yes", "--i-know"][..],
        &["restart", "--yes"],
        &["firmware", "verify"],
    ] {
        bench.tool.ok(&[&["-s", "switch2"], command].concat()).await;
    }
    let said = failed(&bench.install(&[]).await);
    assert!(said.contains("switch2 was good for 0 hours"), "{said}");
    // Nobody looked again, or somebody did too early.
    bench.let_all_pass(47 * 3600);
    bench
        .tool
        .ok(&["-s", "switch2", "firmware", "verify"])
        .await;
    bench.let_all_pass(3 * 3600);
    let said = failed(&bench.install(&[]).await);
    assert!(said.contains("switch2 was good for 47 hours"), "{said}");
    assert!(said.contains("`firmware verify -s switch2`"), "{said}");
    bench
        .tool
        .ok(&["-s", "switch2", "firmware", "verify"])
        .await;
    succeeded(&bench.install(&[]).await);
    bench.unharmed();
}

/// They would be what `firmware verify` compares with, and the old partition has the same ones.
#[tokio::test]
async fn lost_settings_do_not_become_the_saved_ones() {
    let bench = Bench::new().await;
    let tool = &bench.tool;
    tool.ok(&["set", "system", "systemContact=me", "--yes"])
        .await;
    tool.ok(&["flash", "save", "--yes"]).await;
    tool.ok(&["settings", "save", "before.json"]).await;
    bench.prepare("switch2").await;
    bench.update_second().await;
    succeeded(&bench.activate("2").await);
    {
        let mut state = tool.fake.state();
        state.set("/system/settings", "", "systemContact", json!("factory"));
        state.saved = state.running.clone();
    }
    tool.ok(&["restart", "--yes"]).await;
    let verify = ["-s", "switch", "firmware", "verify"];
    let said = failed(&tool.run(&verify).await);
    let restore = "`settings restore FILE --yes -s switch`";
    assert!(said.contains(restore), "{said}");
    let saves = tool.fake.state().saves;
    let said = failed(&tool.run(&["flash", "save", "--yes", "--compare"]).await);
    assert!(
        said.contains("`flash save --yes --unverified -s switch`"),
        "{said}"
    );
    assert_eq!(tool.fake.state().saves, saves);
    failed(&tool.run(&verify).await);
    // The old ones are back, but not in the flash.
    tool.ok(&["settings", "restore", "before.json", "--yes"])
        .await;
    let said = failed(&tool.run(&verify).await);
    assert!(said.contains("not saved to flash"), "{said}");
    tool.ok(&["flash", "save", "--yes"]).await;
    tool.ok(&verify).await;
    tool.fake.state().power_cycle();
    tool.ok(&verify).await;
}

const VERIFY: [&str; 4] = ["-s", "switch", "firmware", "verify"];
const RESTART: [&str; 4] = ["-s", "switch", "restart", "--yes"];

/// Trying a version that is older than the one that runs, and going back.
impl Bench {
    /// A tool with a file that is older than what the switch runs.
    async fn older() -> Self {
        let mut bench = Self::new().await;
        bench.firmware = Firmware::version("1.00.14");
        bench.file = bench.write("older.zip", &bench.firmware);
        bench
    }

    /// Installs the older version, and chooses it for the next start.
    async fn choose_older(&self) {
        succeeded(&self.install(&["--older-version"]).await);
        succeeded(&self.activate("2").await);
    }

    /// Goes back to the version that ran before.
    async fn go_back(&self) {
        succeeded(&self.activate("1").await);
        self.tool.ok(&RESTART).await;
    }

    /// Makes sure that the version that ran before runs again, with all that was saved. Returns what is said.
    async fn is_back(&self) -> String {
        let said = self.tool.ok(&VERIFY).await;
        for text in [
            "runs: v1.00.16",
            "Version 1.00.16 runs, which only partition 1 has, so partition 1 runs.",
            "All is good",
        ] {
            assert!(said.contains(text), "{text}: {said}");
        }
        self.unharmed();
        let state = self.tool.fake.state();
        assert_eq!(state.firmware.shown[0], Shown::version("1.00.16"));
        let written: Vec<_> = state.firmware.written.iter().map(|it| it.0).collect();
        assert_eq!(written, [2]);
        assert!(state.running == state.saved);
        said
    }

    /// Where the switch is, and its password, as the configuration has it.
    fn configure(&self, ip: &str, password: &str) {
        let path = self.tool.path("network.json");
        let mut config: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        config["switch"]["ip"] = json!(ip);
        config["switch"]["password"] = json!(password);
        std::fs::write(path, config.to_string()).unwrap();
    }
}

/// With a flag of its own, and with consent.
#[tokio::test]
async fn an_older_version_is_only_installed_if_that_is_said() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    for (flags, possible) in [
        (&[][..], false),
        (&["--same-version"], false),
        (&["--older-version"], true),
        (&["--older-version", "--same-version"], true),
    ] {
        let check = [&["--with-switch"], flags].concat();
        let check = bench.with_file(&["firmware", "check"], &check);
        let plan = [&["--dry-run"], flags].concat();
        let plan = bench.with_file(&["firmware", "install"], &plan);
        for args in [check, plan] {
            let output = tool.run(&args).await;
            assert_eq!(output.status.success(), possible, "{output:?}");
            let said = text(&output);
            let refused = said.contains("is older than the 1.00.16 that runs");
            assert_eq!(refused, !possible, "{said}");
            assert!(possible || said.contains("--older-version"), "{said}");
            assert!(said.contains("WARNING: VERSION 1.00.14 IS OLDER"), "{said}");
        }
        if !possible {
            let said = failed(&bench.install(flags).await);
            assert!(said.contains("nothing was sent"), "{said}");
        }
    }
    // What can go wrong is told before anybody says yes.
    let risks = [
        "VERSION 1.00.14 IS OLDER than the 1.00.16 that runs",
        "only for tests",
        "settings of the factory (address 192.168.10.200",
        "spanning tree off",
        "reset the saved ones",
        "security problems",
        "the boot loader chooses the partition",
        "older than what partition 2 has, too: IMG-1.00.16",
    ];
    let flag = ["--older-version"];
    for (consent, code) in [
        (&[][..], 1),
        (&["--yes"], 1),
        (&["--i-know"], 1),
        (&["--dry-run"], 0),
    ] {
        let plan = [&flag, consent].concat();
        let plan = bench.with_file(&["firmware", "install"], &plan);
        let said = failed_with(&tool.run(&plan).await, code);
        for risk in risks {
            assert!(said.contains(risk), "{risk}: {said}");
        }
    }
    let plan = bench.with_file(&["--json", "firmware", "install", "--dry-run"], &flag);
    let value: Value = serde_json::from_str(&tool.ok(&plan).await).unwrap();
    assert_eq!(value["planned"]["risks"].as_array().unwrap().len(), 5);
    assert!(bench.sent().is_empty());
    // And again, while it can still be stopped.
    let said = succeeded(&bench.install(&flag).await);
    let upload = said.find("uploading").unwrap();
    for risk in risks {
        let told = said.find(risk);
        assert!(told.is_some_and(|told| told < upload), "{risk}: {said}");
    }
    assert!(said.contains("save nothing to flash"), "{said}");
    bench.unharmed();
}

/// The whole way there, and back.
#[tokio::test]
async fn an_older_version_can_be_tried_and_left() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    let saves = tool.fake.state().saves;
    let trial = ["--older-version", "--upload-only", "--backup", "tried"];
    succeeded(&bench.install(&trial).await);
    succeeded(&bench.install(&["--older-version"]).await);
    // It did not start so far.
    let said = failed(&tool.run(&VERIFY).await);
    assert!(!said.contains("Version 1.00.14 runs"), "{said}");
    let said = succeeded(&bench.activate("2").await);
    assert!(said.contains("VERSION 1.00.14 IS OLDER"), "{said}");
    let said = failed(&tool.run(&["restart"]).await);
    assert!(said.contains("WARNING: VERSION 1.00.14 IS OLDER"), "{said}");
    let said = succeeded(&tool.run(&RESTART).await);
    assert!(said.contains("settings of the factory"), "{said}");
    assert!(said.contains("`firmware verify -s switch`"), "{said}");
    // Which version runs shows which partition does.
    let said = tool.ok(&VERIFY).await;
    for text in [
        "runs: v1.00.14",
        "Version 1.00.14 runs, which only partition 2 has, so partition 2 runs.",
        "IT IS OLDER than what partition 1 has: IMG-1.00.16",
        "save nothing to flash",
        "All is good",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let value = tool.ok(&[&["--json"][..], &VERIFY].concat()).await;
    let value: Value = serde_json::from_str(&value).unwrap();
    for (name, wanted) in [
        ("runs_from", json!(2)),
        ("shown", json!(2)),
        ("is_certain", json!(true)),
        ("newer", json!(1)),
        ("way_back", json!(1)),
        ("saved_by_newer", json!(true)),
        ("problems", json!([])),
    ] {
        assert_eq!(value["verification"][name], wanted, "{name}");
    }
    // As it was printed.
    let line = said.lines().find(|line| line.starts_with("The way back"));
    let commands = commands(line.unwrap());
    assert_eq!(
        commands,
        [
            "firmware activate 1 --yes --i-know -s switch",
            "restart --yes -s switch",
            "firmware verify -s switch",
        ]
    );
    for command in commands {
        let args: Vec<_> = command.split(' ').collect();
        tool.ok(&args).await;
    }
    let said = bench.is_back().await;
    assert!(!said.contains("IT IS OLDER"), "{said}");
    assert_eq!(tool.fake.state().saves, saves);
    // The partitions differ now, so what was there before comes back after three days.
    let same = bench.write("same.zip", &Firmware::version("1.00.16"));
    let plan = ["-s", "switch", "firmware", "install", "--dry-run"];
    let same: Vec<_> = plan
        .into_iter()
        .chain(same.iter().map(String::as_str))
        .chain(["--same-version"])
        .collect();
    bench.let_pass("switch", 2 * 86400);
    let said = failed(&tool.run(&same).await);
    assert!(said.contains("three days"), "{said}");
    bench.let_pass("switch", 2 * 86400);
    let said = tool.ok(&same).await;
    assert!(
        said.contains("writes version 1.00.16 to partition 2"),
        "{said}"
    );
}

/// What was saved is still there for the version that saved it.
#[tokio::test]
async fn an_older_version_that_loses_the_settings_can_be_left() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    tool.ok(&["set", "system", "systemContact=mine", "--yes"])
        .await;
    tool.ok(&["flash", "save", "--yes"]).await;
    let saves = tool.fake.state().saves;
    tool.fake.state().firmware.older.loses_settings = true;
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    for _ in 0..2 {
        let said = failed(&tool.run(&VERIFY).await);
        for text in [
            "Version 1.00.14 runs, which only partition 2 has, so partition 2 runs.",
            "THE SWITCH MAY HAVE COME UP WITH THE SETTINGS OF THE FACTORY: spanning tree is off",
            "Do not save to flash",
            "which saves by itself",
            "Go back to partition 1",
            "what was saved may still be there",
            "`settings restore FILE --yes -s switch`",
            "The way back: `firmware activate 1 --yes --i-know -s switch`",
            "setting: system.systemContact: \"mine\" -> \"Default Contact\"",
        ] {
            assert!(said.contains(text), "{text}: {said}");
        }
        assert!(!said.contains("All is good"), "{said}");
        // Nothing advises to keep them.
        assert!(!said.contains("flash save --yes"), "{said}");
        let said = failed(&tool.run(&["flash", "save", "--yes"]).await);
        assert!(
            said.contains("v1.00.14, which is older than the v1.00.16"),
            "{said}"
        );
        assert!(said.contains("`firmware verify -s switch`"), "{said}");
        assert!(!said.contains("--unverified"), "{said}");
    }
    assert_eq!(tool.fake.state().saves, saves);
    bench.go_back().await;
    bench.is_back().await;
    let state = tool.fake.state();
    let contact = state.get("/system/settings", "", "systemContact");
    assert_eq!((contact, state.saves), (json!("mine"), saves));
}

/// So is one that is where the other switch is.
#[tokio::test]
async fn an_older_version_at_the_address_of_the_factory_can_be_left() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    let saves = {
        let mut state = tool.fake.state();
        state.firmware.older.loses_settings = true;
        state.firmware.older.moves = true;
        state.firmware.older.forgets_password = true;
        // Nobody looks there while it starts.
        state.restart_looks = 0;
        state.saves
    };
    bench.choose_older().await;
    let said = failed(&tool.run(&RESTART).await);
    for text in [
        "cannot be looked at, and was to start partition 2, with version 1.00.14",
        "WITH THE SETTINGS OF THE FACTORY (address 192.168.10.200, which another switch may have as well",
        "Save nothing",
        "It comes up with other settings",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    // Before the end of the wait, too.
    assert_eq!(said.matches("OF THE FACTORY").count(), 2, "{said}");
    for args in [&VERIFY[..], &["firmware", "status"]] {
        let said = failed(&tool.run(args).await);
        assert!(said.contains("WITH THE SETTINGS OF THE FACTORY"), "{said}");
    }
    // There.
    let there = format!("{SECOND_ADDRESS}:{}", tool.fake.address().port());
    bench.configure(&there, FACTORY_PASSWORD);
    let said = failed(&tool.run(&VERIFY).await);
    for text in [
        "Version 1.00.14 runs, which only partition 2 has, so partition 2 runs.",
        "SETTINGS OF THE FACTORY: spanning tree is off, the password is the one of a new switch",
        "The way back: `firmware activate 1 --yes --i-know -s switch`",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    failed(&tool.run(&["flash", "save", "--yes"]).await);
    // That takes somebody a while.
    bench.let_pass("switch", 3600);
    succeeded(&bench.activate("1").await);
    let said = failed(&tool.run(&RESTART).await);
    assert!(said.contains("be back with its own"), "{said}");
    // And back.
    bench.configure(&tool.fake.host(), PASSWORD);
    bench.is_back().await;
    assert_eq!(tool.fake.state().saves, saves);
    // This tool did not see that start.
    let said = tool.ok(&["firmware", "status"]).await;
    assert!(
        said.contains("this tool did not make the last start"),
        "{said}"
    );
}

/// Then going back is not enough.
#[tokio::test]
async fn settings_that_an_older_version_reset_can_be_put_back() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    tool.ok(&["settings", "save", "before.json"]).await;
    {
        let mut state = tool.fake.state();
        state.firmware.older.loses_settings = true;
        state.firmware.older.resets_saved = true;
    }
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    failed(&tool.run(&VERIFY).await);
    bench.go_back().await;
    let said = failed(&tool.run(&VERIFY).await);
    for text in [
        "Version 1.00.16 runs, which only partition 1 has, so partition 1 runs.",
        "SETTINGS OF THE FACTORY",
        "Do not save to flash",
        "`settings restore FILE --yes -s switch` with a file from before",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    assert!(!said.contains("flash save --yes"), "{said}");
    // Nor is the other version the way back for what is gone in both.
    assert!(!said.contains("Go back to partition 2"), "{said}");
    failed(&tool.run(&["flash", "save", "--yes"]).await);
    let restore = ["settings", "restore", "before.json", "--yes"];
    let consent = ["--i-know", "--no-guard", "--force-own-port"];
    tool.ok(&[&restore[..], &consent].concat()).await;
    let said = failed(&tool.run(&VERIFY).await);
    assert!(said.contains("`flash save --yes -s switch`"), "{said}");
    tool.ok(&["flash", "save", "--yes"]).await;
    let said = tool.ok(&VERIFY).await;
    assert!(said.contains("All is good"), "{said}");
    bench.unharmed();
}

/// Also if all is as it should be, as what it does not know of the settings may not show.
#[tokio::test]
async fn nothing_is_saved_with_an_older_version() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    let saves = tool.fake.state().saves;
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    tool.ok(&VERIFY).await;
    tool.ok(&["set", "system", "systemContact=x", "--yes"])
        .await;
    let said = failed(&tool.run(&VERIFY).await);
    assert!(said.contains("better lost with the next start"), "{said}");
    assert!(!said.contains("flash save --yes"), "{said}");
    let said = failed(&tool.run(&["flash", "save", "--yes"]).await);
    assert!(
        said.contains("the newer version gets what the older one saves"),
        "{said}"
    );
    assert_eq!(tool.fake.state().saves, saves);
    bench.go_back().await;
    bench.is_back().await;
    // Who stays with it can insist, and goes on as usual then.
    let bench = Bench::older().await;
    let tool = &bench.tool;
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    tool.ok(&VERIFY).await;
    let said = failed(&tool.run(&["flash", "save", "--yes"]).await);
    let save = commands(&said)
        .into_iter()
        .find(|command| command.starts_with("flash save"));
    let save: Vec<_> = save.unwrap().split(' ').collect();
    tool.ok(&save).await;
    let said = tool.ok(&VERIFY).await;
    assert!(said.contains("IT IS OLDER"), "{said}");
    assert!(!said.contains("save nothing"), "{said}");
    tool.ok(&["flash", "save", "--yes"]).await;
}

/// It need not know what the tool asks, nor call things the same.
#[tokio::test]
async fn an_older_version_that_answers_otherwise_can_be_left() {
    type Knob = fn(&mut Older);
    let knobs: [(Knob, bool); 4] = [
        (|older| older.does_not_tell = true, true),
        (|older| older.says = Some("Idle"), true),
        (|older| older.shows_otherwise = true, false),
        (
            |older| older.lacks = ["/system/boardinfo", "/system/utilization"].into(),
            false,
        ),
    ];
    for (index, (knob, seems_busy)) in knobs.into_iter().enumerate() {
        let bench = Bench::older().await;
        let tool = &bench.tool;
        knob(&mut tool.fake.state().firmware.older);
        bench.choose_older().await;
        tool.ok(&RESTART).await;
        let output = tool.run(&VERIFY).await;
        assert_eq!(output.status.success(), !seems_busy, "{index}: {output:?}");
        let said = text(&output);
        let runs = "Version 1.00.14 runs, which only partition 2 has, so partition 2 runs.";
        assert!(said.contains(runs), "{index}: {said}");
        if seems_busy {
            // Something may be being written, so nothing advises a restart.
            assert!(said.contains("`firmware watch -s switch`"), "{said}");
            assert!(
                said.contains("partition 1 is the way back once that is over"),
                "{said}"
            );
            assert!(!said.contains("restart --yes"), "{said}");
            failed(&bench.activate("1").await);
            let watched = tool.run(&["-s", "switch", "firmware", "watch"]).await;
            let said = succeeded(&watched);
            assert!(said.contains("nothing can be going on"), "{said}");
        }
        // How to go back is told in any case.
        let said = text(&tool.run(&VERIFY).await);
        let found = commands(&said).join("; ");
        let back = "firmware activate 1 --yes --i-know -s switch; restart --yes -s switch";
        assert!(found.contains(back), "{index}: {said}");
        assert!(said.contains(runs), "{index}: {said}");
        bench.go_back().await;
        bench.is_back().await;
    }
}

/// What it does not know of the settings is not there, so it is not good.
#[tokio::test]
async fn settings_that_an_older_version_does_not_know_are_told() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.older.lacks = ["/system/settings/dos"].into();
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    let said = failed(&tool.run(&VERIFY).await);
    for text in [
        "so partition 2 runs",
        "not compared: dos",
        "the settings are not what was saved",
        "Go back to partition 1",
        // That helps only those who stay.
        "Not in a test, as the newer version gets what this one saves",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    assert!(!said.contains("OF THE FACTORY"), "{said}");
    bench.go_back().await;
    bench.is_back().await;
}

/// As for a newer one.
#[cfg(unix)]
#[tokio::test]
async fn a_write_of_an_older_version_whose_run_is_killed_can_be_followed() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.write_time = Duration::from_secs(600);
    let args = bench.with_file(
        &["-s", "switch", "firmware", "install", "--older-version"],
        &CONSENT,
    );
    let mut child = tool
        .command(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    bench.until_writing().await;
    signal(&child, "-KILL").await;
    child.wait().await.unwrap();
    let sent = bench.sent();
    let again = bench.activate("2").await;
    for output in [again, tool.run(&RESTART).await, tool.run(&args).await] {
        let said = failed(&output);
        assert!(said.contains("firmware may be being written"), "{said}");
    }
    assert_eq!(bench.sent(), sent);
    tool.fake.state().firmware.write_time = Duration::ZERO;
    let said = tool.ok(&["-s", "switch", "firmware", "watch"]).await;
    for text in [
        "says that it wrote version 1.00.14 to partition 2",
        "version 1.00.14 IS OLDER than the 1.00.16",
        "`firmware activate 2 --yes --i-know -s switch`",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    succeeded(&bench.activate("2").await);
    tool.ok(&RESTART).await;
    let said = tool.ok(&VERIFY).await;
    assert!(said.contains("so partition 2 runs"), "{said}");
    bench.go_back().await;
    bench.is_back().await;
}

/// The commands of the line that begins with a text.
fn commands_after(said: &str, begin: &str) -> Vec<String> {
    let mut lines = said.lines().filter(|line| line.starts_with(begin));
    let found = lines.next().map(commands).unwrap_or_default();
    found.into_iter().map(str::to_owned).collect()
}

/// Also while that one runs, when only the partition that is to be overwritten has the newer one.
#[tokio::test]
async fn files_that_are_older_than_the_way_back_are_told() {
    let mut bench = Bench::older().await;
    bench.choose_older().await;
    bench.tool.ok(&RESTART).await;
    bench.tool.ok(&VERIFY).await;
    bench.firmware = Firmware::version("1.00.15");
    bench.file = bench.write("between.zip", &bench.firmware);
    let check = bench.with_file(&["firmware", "check"], &["--with-switch"]);
    let said = failed(&bench.tool.run(&check).await);
    let warning = "WARNING: VERSION 1.00.15 IS OLDER than the 1.00.16 in partition 1";
    assert!(said.contains(warning), "{said}");
    assert!(said.contains("--older-version"), "{said}");
    let said = bench
        .tool
        .ok(&[&check[..], &["--older-version"]].concat())
        .await;
    assert!(said.contains(warning), "{said}");
    // The one from before is newer than what runs, and not older than anything.
    bench.firmware = Firmware::version("1.00.16");
    bench.file = bench.write("before.zip", &bench.firmware);
    let check = bench.with_file(&["firmware", "check"], &["--with-switch"]);
    let said = bench.tool.ok(&check).await;
    assert!(!said.contains("WARNING"), "{said}");
}

/// It is never the version that did not save them, however often that is asked.
#[tokio::test]
async fn nobody_is_sent_to_and_fro_for_lost_settings() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    tool.ok(&VERIFY).await;
    // The web page saves by itself.
    {
        let mut state = tool.fake.state();
        state.set("/system/settings", "", "systemContact", json!("web"));
        state.web_page_saves();
    }
    bench.go_back().await;
    let said = failed(&tool.run(&VERIFY).await);
    assert!(said.contains("runs: v1.00.16"), "{said}");
    for text in [
        "Go back to partition",
        "The way back",
        "firmware activate 2",
        "restart --yes",
    ] {
        assert!(!said.contains(text), "{text}: {said}");
    }
    let restore = "`settings restore FILE --yes -s switch`";
    assert!(said.contains(restore), "{said}");
    // As long as the printed line is followed.
    let bench = Bench::older().await;
    let tool = &bench.tool;
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    tool.ok(&VERIFY).await;
    {
        let mut state = tool.fake.state();
        state.firmware.older.loses_settings = true;
        state.firmware.older.resets_saved = true;
        state.power_cycle();
    }
    let mut ran = Vec::new();
    for _ in 0..4 {
        let said = failed(&tool.run(&VERIFY).await);
        ran.push(tool.fake.state().firmware.running);
        for command in commands_after(&said, "The way back") {
            let args: Vec<_> = command.split(' ').collect();
            text(&tool.run(&args).await);
        }
    }
    assert_eq!(ran, [2, 1, 1, 1]);
    bench.unharmed();
}

/// Then it only has to be started, and nothing undoes the choice, whoever made it.
#[tokio::test]
async fn a_way_back_that_is_chosen_only_has_to_be_started() {
    for (lost, by_page) in [(false, false), (true, false), (false, true)] {
        let bench = Bench::older().await;
        let tool = &bench.tool;
        bench.choose_older().await;
        tool.ok(&RESTART).await;
        tool.ok(&VERIFY).await;
        tool.ok(&["set", "system", "systemContact=x", "--yes"])
            .await;
        if by_page {
            tool.fake.state().firmware.active = 1;
        } else {
            succeeded(&bench.activate("1").await);
        }
        if lost {
            let mut state = tool.fake.state();
            state.set("/stp", "", "enable", json!(false));
        }
        let said = failed(&tool.run(&VERIFY).await);
        for text in [
            "firmware activate 2",
            "Go back to partition 2",
            "flash save --yes",
        ] {
            assert!(!said.contains(text), "{text}: {said}");
        }
        let status = tool.ok(&["-s", "switch", "firmware", "status"]).await;
        assert!(!status.contains("flash save --yes"), "{status}");
        let back = commands_after(&said, "The way back");
        let wanted = ["restart --yes -s switch", "firmware verify -s switch"];
        assert_eq!(back, wanted, "{said}");
        for command in back {
            let args: Vec<_> = command.split(' ').collect();
            tool.ok(&args).await;
        }
        bench.is_back().await;
    }
}

/// After the test, it is a good version with an older one next to it.
#[tokio::test]
async fn the_older_version_is_not_called_the_way_back() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    tool.ok(&VERIFY).await;
    bench.go_back().await;
    let said = bench.is_back().await;
    assert!(!said.contains("The way back"), "{said}");
    // If the newer one turns out to be bad, how to start the older one is told, and what that means.
    for text in [
        "older than the 1.00.16 that saved the settings",
        "firmware activate 2 --yes --i-know -s switch",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    let value = tool.ok(&[&["--json"][..], &VERIFY].concat()).await;
    let value: Value = serde_json::from_str(&value).unwrap();
    assert_eq!(value["verification"]["way_back"], json!(null));
    assert_eq!(value["verification"]["older_one"], json!(2));
}

/// What an older version says all the time is about no write, and the partition that ran before is not bad because of it.
#[tokio::test]
async fn words_of_an_older_version_do_not_make_the_way_back_bad() {
    for seen in [true, false] {
        let bench = Bench::older().await;
        let tool = &bench.tool;
        tool.fake.state().firmware.older.says = Some("Upgrade Fail");
        bench.choose_older().await;
        if seen {
            tool.ok(&RESTART).await;
        } else {
            bench.let_pass("switch", 900);
            tool.fake.state().power_cycle();
        }
        let said = text(&tool.run(&VERIFY).await);
        let mut found = commands(&said).into_iter();
        let goes_back = "firmware activate 1 --yes --i-know -s switch";
        assert!(found.any(|command| command == goes_back), "{said}");
        // Nothing sends anybody to the one that runs.
        assert!(!said.contains("`, or 2"), "{said}");
        assert!(!said.contains("activate 2"), "{said}");
        // Somebody does so nevertheless.
        text(&bench.activate("2").await);
        tool.ok(&RESTART).await;
        text(&tool.run(&VERIFY).await);
        assert_eq!(bench.memory().failed, None, "{:?}", bench.memory());
        // Also if it stops saying that.
        tool.fake.state().firmware.older.says = None;
        tool.ok(&RESTART).await;
        tool.ok(&VERIFY).await;
        assert_eq!(bench.memory().failed, None, "{:?}", bench.memory());
        bench.let_pass("switch", 4000);
        let status = tool.ok(&["-s", "switch", "firmware", "status"]).await;
        assert!(status.contains("three days"), "{status}");
        bench.go_back().await;
        bench.is_back().await;
        // Nor the one that was tried.
        assert_eq!(bench.memory().failed, None, "{:?}", bench.memory());
    }
}

/// Nothing is wrong with what it shows, and the way back is told with commands that work.
#[tokio::test]
async fn other_words_after_a_start_that_nobody_saw_are_no_alarm() {
    for trusted in [false, true] {
        let bench = Bench::older().await;
        let tool = &bench.tool;
        tool.ok(&RESTART).await;
        bench.let_pass("switch", 4000);
        tool.fake.state().firmware.older.shows_otherwise = true;
        bench.choose_older().await;
        bench.let_pass("switch", 900);
        tool.fake.state().power_cycle();
        bench.let_pass("switch", 7200);
        if trusted {
            // Somebody says that the older one starts, which does not make the newer one bad.
            let trust = ["firmware", "trust", "2", "--yes", "--i-know"];
            let said = failed(&tool.run(&[&trust[..], &ON_SWITCH].concat()).await);
            let back = "`firmware activate 1 --yes --i-know -s switch`";
            assert!(said.contains(back), "{said}");
        }
        let said = text(&tool.run(&VERIFY).await);
        for text in ["neither is known", "get help", "never seen to start"] {
            assert!(!said.contains(text), "{text}: {said}");
        }
        let back = "`firmware activate 1 --yes --i-know -s switch`";
        assert!(said.contains(back), "{said}");
        assert!(said.contains("Version 1.00.14 runs"), "{said}");
        bench.go_back().await;
        bench.is_back().await;
    }
}

/// That all was good with one version, or at another start, says nothing about this one.
#[tokio::test]
async fn lost_settings_are_not_saved_after_another_start_than_the_good_one() {
    for by_page in [true, false] {
        let bench = Bench::older().await;
        let tool = &bench.tool;
        bench.choose_older().await;
        tool.ok(&RESTART).await;
        tool.ok(&VERIFY).await;
        if !by_page {
            // It was also good with the newer one, and the older one starts without this tool.
            bench.go_back().await;
            bench.is_back().await;
            bench.let_pass("switch", 900);
        }
        {
            let mut state = tool.fake.state();
            state.firmware.older.loses_settings = true;
            state.firmware.older.resets_saved = true;
            state.firmware.active = 2;
            state.power_cycle();
        }
        // The web page chooses the newer one, and restarts.
        bench.let_pass("switch", 900);
        {
            let mut state = tool.fake.state();
            state.firmware.active = 1;
            state.power_cycle();
        }
        let saves = tool.fake.state().saves;
        let said = failed(&tool.run(&VERIFY).await);
        assert!(said.contains("SETTINGS OF THE FACTORY"), "{said}");
        assert!(said.contains("Do not save to flash"), "{said}");
        let said = failed(&tool.run(&["flash", "save", "--yes"]).await);
        assert!(said.contains("may have started with other"), "{said}");
        assert_eq!(tool.fake.state().saves, saves);
    }
}

/// Neither what is refused then, nor what would make the changes of a test stay.
#[tokio::test]
async fn nothing_advises_to_save_with_an_older_version() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    bench.choose_older().await;
    tool.fake.state().power_cycle();
    tool.ok(&VERIFY).await;
    tool.ok(&["set", "system", "systemContact=x", "--yes"])
        .await;
    let verified = failed(&tool.run(&VERIFY).await);
    let status = tool.ok(&["-s", "switch", "firmware", "status"]).await;
    for said in [verified, status] {
        assert!(!said.contains("flash save --yes"), "{said}");
        assert!(said.contains("`restart --yes -s switch`"), "{said}");
    }
    // It would read the settings of the newer one once more.
    let said = failed(&tool.run(&["-s", "switch", "restart"]).await);
    let warning = "WARNING: VERSION 1.00.14 IS OLDER than the 1.00.16 that saved the settings";
    assert!(said.contains(warning), "{said}");
}

/// It is lost with the restart anyway.
#[cfg(unix)]
#[tokio::test]
async fn a_restore_that_was_killed_does_not_bar_the_way_back() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    tool.ok(&["-s", "switch", "settings", "save", "before.json"])
        .await;
    tool.fake.state().firmware.older.loses_settings = true;
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    let restore = ["-s", "switch", "settings", "restore", "before.json"];
    let mut child = tool
        .command(&[&restore[..], &["--yes"]].concat())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    bench
        .until(|state| state.get("/stp", "", "enable") == true)
        .await;
    signal(&child, "-KILL").await;
    child.wait().await.unwrap();
    let said = failed(&tool.run(&VERIFY).await);
    assert!(said.contains("Go back to partition 1"), "{said}");
    assert!(!said.contains("flash save --yes"), "{said}");
    let commands = commands_after(&said, "The way back");
    assert_eq!(commands.len(), 3, "{said}");
    // What is printed about it can be copied, too.
    for args in [
        &["-s", "switch", "unfinished", "show"][..],
        &["-s", "switch", "health"],
        &["-s", "switch", "flash", "status"],
        &["-s", "switch", "flash", "save", "--yes"],
        &VERIFY,
    ] {
        let said = text(&tool.run(args).await);
        for part in said.split('`').skip(1).step_by(2) {
            let is_named = part.contains(" -s switch") || !part.starts_with("unfinished");
            assert!(is_named, "{part}: {said}");
        }
    }
    for command in commands {
        let args: Vec<_> = command.split(' ').collect();
        tool.ok(&args).await;
    }
    bench.is_back().await;
}

/// The web page is left then, and what the tool knows.
#[tokio::test]
async fn an_older_version_that_does_not_tell_what_runs_is_explained() {
    for path in ["/system/firmware", "/system/status"] {
        let bench = Bench::older().await;
        let tool = &bench.tool;
        tool.fake.state().firmware.older.lacks = [path].into();
        bench.choose_older().await;
        let restarted = tool.run(&RESTART).await;
        let mut outputs = vec![
            tool.run(&VERIFY).await,
            tool.run(&["-s", "switch", "firmware", "status"]).await,
            bench.activate("1").await,
        ];
        assert_eq!(tool.fake.state().firmware.running, 2);
        if path == "/system/status" {
            // Also while it waits.
            let told = text(&restarted).matches("Dual Image").count();
            assert_eq!(told, 2, "{restarted:?}");
            outputs.push(restarted);
        } else {
            succeeded(&restarted);
        }
        for output in outputs {
            let said = failed(&output);
            for text in ["1.00.14", "Save nothing", "web page", "Dual Image"] {
                assert!(said.contains(text), "{path}, {text}: {said}");
            }
            assert!(!said.contains("did not finish within"), "{said}");
            assert!(said.contains("partition 1"), "{said}");
        }
        failed(&tool.run(&["flash", "save", "--yes"]).await);
        // As it says.
        {
            let mut state = tool.fake.state();
            state.firmware.active = 1;
            state.power_cycle();
        }
        bench.is_back().await;
    }
}

/// If it does not start, the other one may.
#[tokio::test]
async fn an_older_version_that_does_not_start_is_told() {
    let bench = Bench::older().await;
    let tool = &bench.tool;
    tool.fake.state().firmware.does_not_start = Some(2);
    bench.choose_older().await;
    tool.ok(&RESTART).await;
    let said = failed(&tool.run(&VERIFY).await);
    assert!(said.contains("runs: v1.00.16"), "{said}");
    assert!(!said.contains("Version 1.00.14 runs"), "{said}");
    assert!(said.contains("which did not start"), "{said}");
    let said = failed(&tool.run(&RESTART).await);
    assert!(said.contains("which did not start"), "{said}");
    bench.go_back().await;
    bench.is_back().await;
}
