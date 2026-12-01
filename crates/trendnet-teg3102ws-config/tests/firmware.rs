//! Firmware, against a fake switch, and made-up files.

mod support;

use std::collections::BTreeSet;
use std::future::{Future, pending, ready};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use support::firmware::{Ends, Part, Shown, make_older};
use support::made_up::{self, Firmware, KERNEL_CREATED};
use support::{FACTORY_PASSWORD, FakeSwitch, SWITCH_MAC, State, USER};
use trendnet_teg3102ws_config::firmware::{
    Checks, FirmwareMemory, FirmwareVerification, Inspection, InstallOptions, Installed,
    OtherSwitch, PartitionId, ProblemKind, Watched, WriteEnd, WriteRecord,
};
use trendnet_teg3102ws_config::{
    Change, Consent, Error, Login, Password, PortId, Result, Store, Switch, Timing, health,
};

const ADVANCED: &str = "/system/firmware/advanced";

/// The fake switch needs this long to notice whether a connection ended.
const LOOK_AT_CONNECTION: Duration = Duration::from_millis(250);

/// What is sent for a good installation, without what only reads.
const INSTALLING: [&str; 4] = [
    "GET /api/system/config/backup",
    "POST /cgi-bin/data.cgi?image_upload",
    "POST /cgi-bin/data.cgi?image_check",
    r#"PATCH /api/system/firmware/advanced {"reboot":false,"upgradeImageChecked":true,"upgradePartition":2}"#,
];

/// For how long the switch is up.
const UP: u64 = 100_000;

/// A switch that is ready for an installation, and a file.
struct Bench {
    fake: FakeSwitch,
    directory: tempfile::TempDir,
    firmware: Firmware,
    options: InstallOptions,
    /// What was remembered at first.
    fresh: FirmwareMemory,
}

impl Bench {
    async fn new() -> Self {
        Self::of(|_| {}).await
    }

    /// The same with a switch that was set up in another way. This tool restarted it a day ago, as otherwise nothing shows
    /// which partition runs.
    async fn of(set_up: impl FnOnce(&mut State)) -> Self {
        let mut bench = Self {
            fake: FakeSwitch::start().await,
            directory: tempfile::tempdir().unwrap(),
            firmware: Firmware::default(),
            options: InstallOptions::default(),
            fresh: FirmwareMemory::default(),
        };
        // As on the real ones, somebody set the clock.
        bench.fake.state().set_clock(now());
        set_up(&mut bench.fake.state());
        let mut client = bench.client();
        client.save_to_flash(false).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(UP);
        client.firmware_status().await.unwrap();
        bench.fake.state().received.clear();
        bench.fresh = bench.memory();
        bench
    }

    /// The same with a file that is older than what the switch runs, and wanted.
    async fn older() -> Self {
        let mut bench = Self::new().await;
        bench.firmware = Firmware::version("1.00.14");
        bench.options.allowed.older = true;
        bench
    }

    /// As if so many seconds passed. The switch goes on running.
    fn let_pass(&self, seconds: u64) {
        self.fake.state().let_pass(seconds);
        self.change_memory(|memory| make_older(memory, seconds));
    }

    /// Somebody pulls the plug, and the switch is up for a while then.
    fn pull_plug(&self) {
        self.pull_plug_for(600);
    }

    /// The same for so long that it may not show any more. The uptime begins a minute after something was done.
    fn pull_plug_for(&self, seconds: u64) {
        self.change_memory(|memory| make_older(memory, 61));
        self.fake.state().power_cycle();
        self.let_pass(seconds);
    }

    /// Somebody else writes a partition with the web page, and the switch says that it failed. It does not start then.
    fn fail_elsewhere(&self, partition: u8, version: &str) {
        self.write_elsewhere(partition, version);
        let mut state = self.fake.state();
        state.firmware.status = "Image Write Fail".to_owned();
        state.firmware.does_not_start = Some(partition);
    }

    /// Somebody else writes a partition with the web page, and that ends well, as far as the switch tells.
    fn write_elsewhere(&self, partition: u8, version: &str) {
        let mut state = self.fake.state();
        state.firmware.put(partition, Shown::version(version));
        state.firmware.finish = true;
        state.firmware.status = "None".to_owned();
    }

    /// Somebody else begins to write a partition with the web page.
    fn begin_elsewhere(&self, partition: u8) {
        let mut state = self.fake.state();
        let firmware = &mut state.firmware;
        firmware.upload(Some(vec![Part {
            name: "file".to_owned(),
            file_name: "x".to_owned(),
            kind: "x".to_owned(),
            contents: self.firmware.imag(),
        }]));
        firmware.check();
        let page =
            json!({"upgradePartition": partition, "upgradeImageChecked": true, "reboot": false});
        firmware.patch(&page).unwrap();
        // What the page does is none of this tool's faults.
        firmware.harm.clear();
    }

    fn client(&self) -> Switch {
        self.fake.client_in(self.directory.path())
    }

    /// The same for a configuration that calls the switch something else.
    fn client_called(&self, key: &str) -> Switch {
        let login = Some(FakeSwitch::login());
        Switch::with_timing(key, self.fake.route(), login, Timing::for_tests())
            .unwrap()
            .allow_changes()
            .with_store(Store::open(self.directory.path(), key).unwrap())
    }

    fn with_timing(&self, change: impl FnOnce(&mut Timing)) -> Switch {
        let mut timing = Timing::for_tests();
        change(&mut timing);
        Switch::with_timing(
            "switch",
            self.fake.route(),
            Some(FakeSwitch::login()),
            timing,
        )
        .unwrap()
        .allow_changes()
        .with_store(self.store())
    }

    fn store(&self) -> Store {
        Store::open(self.directory.path(), "switch").unwrap()
    }

    fn memory(&self) -> FirmwareMemory {
        let mac = SWITCH_MAC.parse().unwrap();
        self.store().firmware_of(mac).unwrap()
    }

    fn change_memory(&self, change: impl FnOnce(&mut FirmwareMemory)) {
        let mac = SWITCH_MAC.parse().unwrap();
        self.store().update_firmware(mac, change).unwrap();
    }

    /// Makes this tool remember a write that may go on, as if its run was killed.
    fn remember_writing(&self, record: WriteRecord) {
        self.store()
            .update_firmware(record.mac, |memory| memory.writing = Some(record.clone()))
            .unwrap();
    }

    /// Begins an installation whose end is not seen.
    async fn install_without_an_end(&self) {
        self.fake.state().firmware.ends = Ends::Never;
        let error = self
            .with_timing(|timing| timing.write_limit = Duration::from_millis(500))
            .install(&self.file(), &self.options, |_| Ok(()), pending(), |_| {})
            .await
            .unwrap_err();
        assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    }

    /// Installs another version than the one that is written otherwise.
    async fn install_newer(&self) -> Result<Installed> {
        let newer = inspect(&Firmware::version("1.00.18"));
        let mut client = self.client();
        client
            .install(&newer, &self.options, |_| Ok(()), pending(), |_| {})
            .await
    }

    /// Looks whether all is good after a start.
    #[track_caller]
    fn looks_good(&self) -> impl Future<Output = FirmwareVerification> {
        let mut client = self.client();
        async move {
            let found = client.verify_firmware(None, &[]).await.unwrap();
            assert!(found.is_good(), "{:?}", found.problems);
            found
        }
    }

    /// What must never have happened.
    #[track_caller]
    fn unharmed(&self) {
        let state = self.fake.state();
        assert!(state.firmware.harm.is_empty(), "{:?}", state.firmware.harm);
        assert!(!state.erased);
    }

    fn file(&self) -> Inspection {
        inspect(&self.firmware)
    }

    async fn install(&self) -> Result<Installed> {
        self.install_until(pending(), |_| {}).await
    }

    async fn install_until(
        &self,
        stop: impl Future<Output = ()>,
        progress: impl FnMut(&str),
    ) -> Result<Installed> {
        self.client()
            .install(&self.file(), &self.options, |_| Ok(()), stop, progress)
            .await
    }

    /// What was sent, without what only reads.
    fn sent(&self) -> Vec<String> {
        self.fake.state().change_lines()
    }

    /// The end of the last write.
    fn end(&self) -> WriteEnd {
        self.memory().written.unwrap().end.unwrap()
    }

    /// Waits until the switch writes.
    async fn until_writing(&self) {
        self.until(true).await;
    }

    /// Waits until the switch does not write any more.
    async fn until_not_writing(&self) {
        self.until(false).await;
    }

    async fn until(&self, writing: bool) {
        for _ in 0..2000 {
            if self.fake.state().firmware.is_writing() == writing {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("it did not become so: {writing}");
    }
}

fn inspect(firmware: &Firmware) -> Inspection {
    let data = firmware.package();
    let checks = Checks {
        sha1: Some(made_up::sha1(&data)),
        accepted: firmware.accepted(),
        ..Checks::for_tests()
    };
    Inspection::of("made-up.zip", &data, &checks)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Whether nothing was sent that does something.
fn untouched(state: &State) -> bool {
    state.changes().is_empty() && state.firmware.is_clean() && state.firmware.written.is_empty()
}

/// Whether the switch was not told to write, and has nothing of an installation.
#[track_caller]
fn not_written(bench: &Bench) {
    let state = bench.fake.state();
    assert!(state.firmware.is_clean(), "{:?}", state.firmware.harm);
    let written = state
        .change_lines()
        .iter()
        .any(|line| line.contains("firmware/advanced"));
    assert!(!written, "{:?}", state.change_lines());
    assert!(!state.erased && state.firmware.written.is_empty());
    drop(state);
    assert_eq!(bench.memory(), bench.fresh);
}

#[track_caller]
fn problems(error: &Error) -> &[String] {
    match error {
        Error::FirmwareRefused { problems } => problems,
        other => panic!("{other}"),
    }
}

#[tokio::test]
async fn firmware_goes_to_the_partition_that_does_not_run() {
    let bench = Bench::new().await;
    let mut said = Vec::new();
    let installed = bench
        .install_until(pending(), |text| said.push(text.to_owned()))
        .await
        .unwrap();
    assert!(installed.written);
    assert_eq!(installed.partition, PartitionId::Two);
    assert_eq!(installed.version.to_string(), "1.00.17");
    assert_eq!(installed.active_moved_to, None);
    assert_eq!(
        installed.partitions.second.created.as_deref(),
        Some(KERNEL_CREATED)
    );
    assert_eq!(bench.sent(), INSTALLING);
    let state = bench.fake.state();
    assert!(state.firmware.is_clean(), "{:?}", state.firmware.harm);
    // Like a browser, byte by byte.
    let [upload] = &state.firmware.uploads[..] else {
        panic!("{:?}", state.firmware.uploads.len());
    };
    assert_eq!(upload.contents, bench.firmware.imag());
    assert_eq!(
        (
            upload.name.as_str(),
            upload.file_name.as_str(),
            upload.kind.as_str()
        ),
        (
            "file",
            "TEG-3102WS_fw_v1.00.17.imag",
            "application/octet-stream"
        )
    );
    let written: Vec<_> = state
        .firmware
        .written
        .iter()
        .map(|(partition, _)| *partition)
        .collect();
    assert_eq!(written, [2]);
    // It neither starts it, nor chooses it for the next start.
    assert_eq!((state.firmware.active, state.firmware.running), (1, 1));
    assert_eq!(state.firmware.version, "v1.00.16");
    assert!(state.uptime_base > 0 && !state.erased && state.saves == 1);
    drop(state);
    let memory = bench.memory();
    assert_eq!(memory.writing, None);
    let written = memory.written.unwrap();
    assert_eq!(written.end, Some(WriteEnd::Good));
    assert_eq!(written.mac.to_string(), SWITCH_MAC);
    assert_eq!(Some(written.sha256), bench.file().imag_sha256);
    // What runs is what the next installation has to leave alone, whatever else is known.
    assert_eq!(memory.trusted.unwrap().partition, PartitionId::One);
    // It said when it cannot be stopped any more, before it was so.
    let point = said
        .iter()
        .position(|text| text.contains("SIGTERM"))
        .unwrap();
    assert!(said[..point].iter().any(|text| text.contains("check")));
    assert!(said[point..].iter().any(|text| text.contains("took")));
}

#[tokio::test]
async fn firmware_goes_to_partition_1_if_2_runs() {
    let mut bench = Bench::of(|state| state.firmware.active = 2).await;
    assert_eq!(bench.fake.state().firmware.running, 2);
    bench.options.allowed.same = true;
    let installed = bench.install().await.unwrap();
    assert_eq!(installed.partition, PartitionId::One);
    let state = bench.fake.state();
    assert!(state.firmware.is_clean(), "{:?}", state.firmware.harm);
    assert_eq!(state.firmware.written[0].0, 1);
    assert_eq!(state.firmware.shown[1], Shown::version("1.00.16"));
}

#[tokio::test]
async fn plans_only_read() {
    let bench = Bench::new().await;
    let mut reader = bench.fake.reader().with_store(bench.store());
    let plan = reader
        .plan_install(&bench.file(), &bench.options)
        .await
        .unwrap();
    assert!(plan.is_possible(), "{:?}", plan.problems);
    assert_eq!(plan.partition, Some(PartitionId::Two));
    assert!(plan.notes.iter().any(|note| note.contains("is lost")));
    reader.plan_activation(PartitionId::Two).await.unwrap();
    reader.firmware_status().await.unwrap();
    assert!(untouched(&bench.fake.state()));
    // Nor could it do anything else.
    let error = reader
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::ReadOnly { .. }), "{error}");
    let error = reader.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::ReadOnly { .. }), "{error}");
    assert!(untouched(&bench.fake.state()));
    assert_eq!(bench.memory(), bench.fresh);
}

/// Whatever speaks against it, nothing at all is sent.
#[tokio::test]
async fn what_speaks_against_an_installation_prevents_it() {
    type Knob = fn(&mut State);
    let knobs: [(&str, Knob); 18] = [
        ("which partition is active", |s| s.firmware.active = 0),
        ("partition 2, which is active, has", |s| {
            s.firmware.active = 2;
            s.firmware.put(2, Shown::version("1.00.15"));
        }),
        ("the partitions differ", |s| {
            s.firmware.put(2, Shown::version("1.00.15"));
        }),
        // Somebody chose it on the web page.
        ("is not known to start", |s| s.firmware.active = 2),
        ("version", |s| s.firmware.version = "new".to_owned()),
        ("which is older", |s| {
            s.firmware.version = "v1.00.18".to_owned();
            s.firmware.put(1, Shown::version("1.00.18"));
            s.firmware.put(2, Shown::version("1.00.18"));
        }),
        ("--same-version", |s| {
            s.firmware.version = "v1.00.17".to_owned();
            s.firmware.put(1, Shown::version("1.00.17"));
            s.firmware.put(2, Shown::version("1.00.17"));
        }),
        ("hardware", |s| s.firmware.hardware = "v2.0R".to_owned()),
        ("flash", |s| s.firmware.flash_type = "NOR32".to_owned()),
        ("number of partitions", |s| s.firmware.partition_count = 1),
        // Left over from a write that the switch did not restart after.
        ("the end of an earlier write", |s| s.firmware.finish = true),
        ("the end of an earlier write", |s| {
            s.firmware.status = "Download Fail".to_owned();
        }),
        ("is writing firmware", |s| {
            s.firmware.status = "Image Writing".to_owned();
        }),
        ("is being uploaded", |s| s.firmware.uploading = Some(5)),
        ("does not say whether", |s| s.firmware.does_not_tell = true),
        ("minutes ago", |s| s.uptime_base = 60),
        ("are not the ones that this tool saved", |s| {
            s.set("/system/settings", "", "systemContact", json!("x"));
        }),
        // Not in a form that could be compared.
        ("not all settings", |s| {
            s.odd_names.insert("/mirroring".to_owned());
        }),
    ];
    for (text, knob) in knobs {
        let bench = Bench::new().await;
        knob(&mut bench.fake.state());
        let error = bench.install().await.unwrap_err();
        let problems = problems(&error).join("; ");
        // The last one is only noticed by the backup, and differs from what was saved as well.
        let found = problems.contains(text) || text == "not all settings";
        assert!(found, "{text}: {problems}");
        let state = bench.fake.state();
        assert!(state.changes().is_empty(), "{:?}", state.change_lines());
        assert!(state.firmware.harm.is_empty() && state.firmware.written.is_empty());
        drop(state);
        assert_eq!(bench.memory().writing, None);
    }
}

#[tokio::test]
async fn files_that_are_not_right_are_not_sent() {
    let bench = Bench::new().await;
    let data = bench.firmware.package();
    let right = Checks {
        sha1: Some(made_up::sha1(&data)),
        accepted: bench.firmware.accepted(),
        ..Checks::for_tests()
    };
    let no_sha1 = Checks {
        sha1: None,
        ..right.clone()
    };
    let not_looked_at = Checks {
        accepted: BTreeSet::new(),
        ..right.clone()
    };
    let mut damaged = data.clone();
    damaged[1000] ^= 1;
    let mut boot_loader = bench.firmware.clone();
    boot_loader
        .members
        .push(made_up::Member::new("930X_u-boot_rescue.bin", b"x"));
    let boot_loader = boot_loader.package();
    // The program that unpacks the archive would find a boot loader.
    let mut hiding = bench.firmware.clone();
    let hidden = made_up::Member::new("930X_u-boot_rescue.bin", b"x");
    *hiding.member_mut("firmware_information.txt") = made_up::Member::hiding(
        "firmware_information.txt",
        &hidden,
        b"\nBOOT_VERSION=03.02.03\n",
    );
    let hiding_accepted = Checks {
        accepted: hiding.accepted(),
        ..right.clone()
    };
    let empty = Firmware {
        kernel: Vec::new(),
        ..bench.firmware.clone()
    };
    let real_size = Checks {
        smallest_kernel: Checks::default().smallest_kernel,
        ..right.clone()
    };
    for (what, data, checks) in [
        ("no SHA-1", &data, no_sha1.clone()),
        ("a script", &data, not_looked_at),
        ("damage", &damaged, no_sha1.clone()),
        ("the .imag", &bench.firmware.imag(), right.clone()),
        ("a boot loader", &boot_loader, no_sha1),
        ("a hidden boot loader", &hiding.package(), hiding_accepted),
        ("no kernel", &empty.package(), right),
        ("a small kernel", &data, real_size),
    ] {
        let checks = Checks {
            sha1: checks.sha1.map(|_| made_up::sha1(data)),
            ..checks
        };
        let file = Inspection::of("TEG-3102WS_fw_v1.00.17.imag", data, &checks);
        let error = bench
            .client()
            .install(&file, &bench.options, |_| Ok(()), pending(), |_| {})
            .await
            .unwrap_err();
        assert!(!problems(&error).is_empty(), "{what}");
        assert!(untouched(&bench.fake.state()), "{what}");
    }
}

#[tokio::test]
async fn nothing_is_sent_before_the_settings_are_stored() {
    let bench = Bench::new().await;
    let file = bench.file();
    let mut client = bench.client();
    let error = client
        .install(
            &file,
            &bench.options,
            |_| Err("the disk is full".to_owned()),
            pending(),
            |_| {},
        )
        .await
        .unwrap_err();
    assert!(problems(&error)[0].contains("the disk is full"), "{error}");
    not_written(&bench);
    assert_eq!(bench.sent(), ["GET /api/system/config/backup"]);
    // What is stored can be used.
    let mut kept = None;
    client
        .install(
            &file,
            &bench.options,
            |backup| {
                kept = Some(backup.clone());
                Ok(())
            },
            pending(),
            |_| {},
        )
        .await
        .unwrap();
    let kept = kept.unwrap();
    assert_eq!(
        Switch::same_backup(&kept.flash, &bench.client().backup().await.unwrap()),
        Some(true)
    );
    assert!(kept.settings.areas.len() > 10 && kept.settings.failed.is_empty());
    assert_eq!(kept.settings.mac.unwrap().to_string(), SWITCH_MAC);
    assert_eq!(kept.status.version.as_deref(), Some("v1.00.16"));
    // A backup that is not understood is none.
    let bench = Bench::new().await;
    bench.fake.state().strange_backups = true;
    let error = bench.install().await.unwrap_err();
    assert!(problems(&error)[0].contains("backup"), "{error}");
    not_written(&bench);
}

#[tokio::test]
async fn uploads_that_stop_halfway_are_cancelled() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.upload_stops_after = Some(500);
    let error = bench.install().await.unwrap_err();
    let Error::FirmwareNotWritten { left, .. } = &error else {
        panic!("{error}");
    };
    assert!(left.contains("does not have the file"), "{left}");
    not_written(&bench);
    assert_eq!(
        bench.sent()[1..],
        [
            "POST /cgi-bin/data.cgi?cancel_proc",
            "POST /cgi-bin/data.cgi?cancel_upgrade_prepare"
        ]
    );
    // And it works the next time.
    bench.fake.state().firmware.upload_stops_after = None;
    bench.install().await.unwrap();
}

#[tokio::test]
async fn an_upload_that_is_stopped_is_cancelled_while_it_goes_on() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.upload_hangs_after = Some(500);
    let uploading = async {
        while bench.fake.state().firmware.uploading.is_none() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    let error = bench.install_until(uploading, |_| {}).await.unwrap_err();
    assert!(error.to_string().contains("told to stop"), "{error}");
    not_written(&bench);
    assert_eq!(bench.sent()[1], "POST /cgi-bin/data.cgi?cancel_proc");
    tokio::time::sleep(LOOK_AT_CONNECTION).await;
    let state = bench.fake.state();
    assert!(state.firmware.uploads.is_empty());
    // A program that does not receive anything any more may not look whether it should stop.
    assert!(!state.firmware.ended_uncancelled);
}

#[tokio::test]
async fn an_upload_that_hangs_is_cancelled_after_a_while() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.upload_hangs_after = Some(500);
    let error = bench
        .with_timing(|timing| {
            timing.upload_limit = Duration::from_millis(300);
            timing.answer = Duration::from_millis(300);
        })
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::FirmwareNotWritten { .. }), "{error}");
    not_written(&bench);
    // Here, the connection ended first.
    tokio::time::sleep(LOOK_AT_CONNECTION).await;
    assert!(bench.fake.state().firmware.ended_uncancelled);
}

#[tokio::test]
async fn files_are_cancelled_whatever_goes_wrong_before_the_write() {
    type Knob = fn(&mut State);
    let knobs: [(&str, Knob); 8] = [
        ("code 5", |s| s.firmware.upload_code = 5),
        ("session", |s| s.firmware.upload_unauthorized = true),
        ("code 7", |s| s.firmware.check_code = 7),
        ("1.00.18", |s| {
            s.firmware.says_version = Some("1.00.18".to_owned());
        }),
        ("version \"\"", |s| {
            s.firmware.says_version = Some(String::new());
        }),
        ("not understood", |s| {
            s.firmware.says_version = Some("not understood".to_owned());
        }),
        ("somebody else", |s| s.firmware.active_moves_at_check = true),
        ("version", |s| {
            s.refuses.clear();
            s.firmware.says_version = Some("IMG-1.00.16".to_owned());
        }),
    ];
    for (text, knob) in knobs {
        let bench = Bench::new().await;
        knob(&mut bench.fake.state());
        let error = bench.install().await.unwrap_err();
        let Error::FirmwareNotWritten { why, left } = &error else {
            panic!("{text}: {error}");
        };
        assert!(why.contains(text), "{text}: {why}");
        assert!(left.contains("does not have the file"), "{text}: {left}");
        not_written(&bench);
        let sent = bench.sent();
        assert_eq!(
            sent.last().unwrap(),
            "POST /cgi-bin/data.cgi?cancel_upgrade_prepare",
            "{text}"
        );
    }
}

/// The switch may forget it after 12 seconds, and somebody else's file may be there then.
#[tokio::test]
async fn a_file_that_was_checked_long_ago_is_not_written() {
    let bench = Bench::new().await;
    let error = bench
        .with_timing(|timing| timing.hold_limit = Duration::ZERO)
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    assert!(error.to_string().contains("too long"), "{error}");
    not_written(&bench);
}

#[tokio::test]
async fn a_file_that_the_switch_keeps_is_told() {
    let bench = Bench::new().await;
    {
        let mut state = bench.fake.state();
        state.firmware.keeps_files = true;
        state.firmware.says_version = Some("1.00.18".to_owned());
    }
    let error = bench.install().await.unwrap_err();
    let Error::FirmwareNotWritten { left, .. } = &error else {
        panic!("{error}");
    };
    assert!(left.contains("MAY STILL HAVE THE FILE"), "{left}");
    assert!(left.contains("Before Firmware Upgrade"), "{left}");
    // The next one waits for that to be over.
    let error = bench.install().await.unwrap_err();
    assert!(problems(&error)[0].contains("uploaded"), "{error}");
}

/// Up to the last moment.
#[tokio::test]
async fn installations_can_be_stopped_until_the_write() {
    for text in ["flash", "uploading", "check"] {
        let bench = Bench::new().await;
        let (tell, told) = tokio::sync::oneshot::channel();
        let mut tell = Some(tell);
        let stop = async move {
            told.await.ok();
        };
        let error = bench
            .install_until(stop, |said| {
                if said.contains(text)
                    && let Some(tell) = tell.take()
                {
                    tell.send(()).unwrap();
                }
            })
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("told to stop"),
            "{text}: {error}"
        );
        not_written(&bench);
    }
}

#[tokio::test]
async fn uploads_can_be_tried_without_writing() {
    let mut bench = Bench::new().await;
    bench.options.upload_only = true;
    let tried = bench.install().await.unwrap();
    assert!(!tried.written);
    assert!(
        tried.notes[0].contains("does not have the file"),
        "{:?}",
        tried.notes
    );
    not_written(&bench);
    assert_eq!(bench.fake.state().firmware.uploads.len(), 1);
    assert_eq!(bench.sent()[..3], INSTALLING[..3]);
    assert_eq!(
        bench.sent()[3..],
        ["POST /cgi-bin/data.cgi?cancel_upgrade_prepare"]
    );
}

/// A large file takes a while.
#[tokio::test]
async fn sessions_that_end_in_the_middle_are_no_problem() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.session_ends_in_upload = true;
    bench.install().await.unwrap();
    assert_eq!(bench.sent(), INSTALLING);
    // Also while it is written.
    let bench = Bench::new().await;
    bench.fake.state().firmware.write_time = Duration::from_millis(400);
    let expire = async {
        bench.until_writing().await;
        for _ in 0..3 {
            bench.fake.state().expire_sessions();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let (installed, ()) = tokio::join!(bench.install(), expire);
    installed.unwrap();
    assert_eq!(bench.sent(), INSTALLING);
}

/// The request to write is sent once, whatever becomes of it.
#[tokio::test]
async fn answers_that_get_lost_are_not_failures() {
    type Knob = fn(&mut State);
    let knobs: [(&str, Knob); 5] = [
        ("lost", |s| s.loses_answers = 1),
        // As if the session had ended, after it did it.
        ("unauthorized", |s| s.unauthorized_changes = 1),
        ("late", |s| s.firmware.answers_at_end = true),
        ("busy", |s| s.firmware.stalls = true),
        ("busy and late", |s| {
            s.firmware.stalls = true;
            s.firmware.answers_at_end = true;
        }),
    ];
    for (what, knob) in knobs {
        for bench in [Bench::new().await, Bench::older().await] {
            // Not for the backup.
            let knob_at_check = |said: &str| {
                if said.contains("WRITING") {
                    knob(&mut bench.fake.state());
                }
            };
            let installed = bench.install_until(pending(), knob_at_check).await;
            assert!(installed.is_ok(), "{what}: {installed:?}");
            assert_eq!(bench.sent(), INSTALLING, "{what}");
            assert_eq!(bench.end(), WriteEnd::Good);
            assert!(bench.fake.state().firmware.harm.is_empty(), "{what}");
        }
    }
}

#[tokio::test]
async fn nothing_stops_a_write() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.write_time = Duration::from_millis(300);
    let mut said = Vec::new();
    let installed = bench
        .install_until(bench.until_writing(), |text| said.push(text.to_owned()))
        .await;
    assert!(installed.unwrap().written);
    let told = said
        .iter()
        .filter(|text| text.contains("told to stop"))
        .count();
    assert_eq!(told, 1, "{said:?}");
    assert_eq!(bench.sent(), INSTALLING);
}

/// The web page takes some of these for a success, and waits forever for others.
#[tokio::test]
async fn writes_that_fail_are_failures() {
    for (ends, text) in [
        (Ends::Says("Download Fail"), "Download Fail"),
        (
            Ends::FinishesAs("Firmware Check Fail"),
            "Firmware Check Fail",
        ),
        (Ends::Finishes, "does not show what was written"),
    ] {
        let bench = Bench::new().await;
        {
            let mut state = bench.fake.state();
            state.firmware.ends = ends.clone();
            state.firmware.keeps_old = true;
        }
        let error = bench.install().await.unwrap_err();
        let Error::FirmwareWrite { what } = &error else {
            panic!("{ends:?}: {error}");
        };
        assert!(what.contains(text), "{ends:?}: {what}");
        assert!(
            what.contains("Do not choose partition 2"),
            "{ends:?}: {what}"
        );
        assert_ne!(bench.end(), WriteEnd::Good);
        assert_eq!(bench.memory().writing, None);
        assert_eq!(bench.sent(), INSTALLING, "{ends:?}");
        // It cannot be chosen, and nothing else is written until the switch restarted.
        let error = bench
            .client()
            .activate(PartitionId::Two, |_| {})
            .await
            .unwrap_err();
        assert!(problems(&error)[0].contains("did not end well"), "{error}");
        let error = bench.install().await.unwrap_err();
        let problems = problems(&error).join("; ");
        assert!(problems.contains("since the last start"), "{problems}");
        assert_eq!(bench.sent(), INSTALLING, "{ends:?}");
    }
}

#[tokio::test]
async fn refused_writes_are_told() {
    let bench = Bench::new().await;
    bench.fake.state().refuses.insert(ADVANCED.to_owned(), 4305);
    let error = bench.install().await.unwrap_err();
    assert!(error.to_string().contains("the upgrade failed"), "{error}");
    assert_eq!(bench.memory(), bench.fresh);
    // It still has the file then, and may write it when somebody else tells it to.
    assert!(
        error.to_string().contains("does not have the file"),
        "{error}"
    );
    assert!(bench.fake.state().firmware.is_clean());
    assert_eq!(bench.sent()[..4], INSTALLING);
    assert_eq!(
        bench.sent()[4..],
        ["POST /cgi-bin/data.cgi?cancel_upgrade_prepare"]
    );
    // A request that the switch ignores is not known to be one that was ignored. But at some time, it would be over.
    let bench = Bench::new().await;
    bench.fake.state().lies.insert(ADVANCED.to_owned());
    let error = bench
        .with_timing(|timing| timing.write_limit = Duration::from_millis(400))
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    assert!(error.to_string().contains("never said how"), "{error}");
    assert!(matches!(bench.end(), WriteEnd::Unclear(_)));
    // So that the switch can be restarted, which is needed before the next try.
    let mut client = bench.client();
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(!problems(&error).is_empty());
    client.restart(|_| {}).await.unwrap();
}

#[tokio::test]
async fn what_the_switch_shows_afterwards_counts() {
    // It says that it wrote, and did not.
    let bench = Bench::new().await;
    bench.fake.state().firmware.keeps_old = true;
    let error = bench.install().await.unwrap_err();
    assert!(error.to_string().contains("as before"), "{error}");
    assert!(matches!(bench.end(), WriteEnd::NotAsExpected(_)));
    // It wrote too much.
    let bench = Bench::new().await;
    bench.fake.state().firmware.writes_both = true;
    let error = bench.install().await.unwrap_err();
    assert!(error.to_string().contains("PARTITION 1 CHANGED"), "{error}");
    // It chose the partition by itself.
    let bench = Bench::new().await;
    bench.fake.state().firmware.moves_active = true;
    let installed = bench.install().await.unwrap();
    assert_eq!(installed.active_moved_to, Some(PartitionId::Two));
    // And can be told to start from the other one again.
    let back = bench
        .client()
        .activate(PartitionId::One, |_| {})
        .await
        .unwrap();
    assert!(back.sent);
    assert_eq!(bench.fake.state().firmware.active, 1);
    // The same with one that went wrong.
    let bench = Bench::new().await;
    {
        let mut state = bench.fake.state();
        state.firmware.moves_active = true;
        state.firmware.ends = Ends::FinishesAs("Image Write Fail");
    }
    let error = bench.install().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("THE NEXT START WOULD BE FROM PARTITION 2"),
        "{error}"
    );
    let mut client = bench.client();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("firmware activate 1"));
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.version, "v1.00.16");
}

#[tokio::test]
async fn a_switch_that_restarts_in_the_middle_is_noticed() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.ends = Ends::Restarts;
    let error = bench.install().await.unwrap_err();
    assert!(error.to_string().contains("restarted"), "{error}");
    assert!(
        error.to_string().contains("next start is from partition 1"),
        "{error}"
    );
    assert_eq!(bench.end(), WriteEnd::Restarted);
    assert_eq!(bench.sent(), INSTALLING);
    let mut client = bench.client();
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(!problems(&error).is_empty());
    // Some hours after a start by this tool, it can be written again: there is nothing in it that could be a way back.
    bench.fake.state().firmware.ends = Ends::Finishes;
    bench.let_pass(2 * 3600);
    let error = bench.install().await.unwrap_err();
    assert!(problems(&error)[0].contains("restart --yes"), "{error}");
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let error = bench.install().await.unwrap_err();
    assert!(problems(&error)[0].contains("firmware verify"), "{error}");
    let verified = client.verify_firmware(None, &[]).await.unwrap();
    assert!(verified.is_good(), "{:?}", verified.problems);
    bench.install().await.unwrap();
    assert_eq!(bench.end(), WriteEnd::Good);
}

/// What everything else does while firmware may be being written.
async fn all_is_refused(bench: &Bench) {
    let before = bench.sent();
    let mut client = bench.client();
    let refused = |result: Result<()>| {
        let error = result.unwrap_err();
        assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    };
    let plan = client
        .plan(
            &Change::parse("system", &["systemContact=x"]).unwrap(),
            Consent::default(),
        )
        .await
        .unwrap();
    refused(client.apply(&plan, pending(), |_| {}).await.map(drop));
    refused(client.save_to_flash(false).await.map(drop));
    refused(client.backup().await.map(drop));
    refused(client.restart(|_| {}).await.map(drop));
    refused(client.ping("192.0.2.1").await.map(drop));
    let ports = [PortId::Physical(1)].into();
    refused(client.clear_counters(&ports).await);
    refused(
        client
            .cable_test(PortId::Physical(3), false)
            .await
            .map(drop),
    );
    refused(client.activate(PartitionId::One, |_| {}).await.map(drop));
    refused(client.accept_unfinished().await);
    let install = client
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await;
    refused(install.map(drop));
    // Reading goes on.
    client.system().await.unwrap();
    client.ports().await.unwrap();
    let status = client.firmware_status().await.unwrap();
    assert!(status.memory.writing.is_some() && !status.run_is_there);
    assert_eq!(status.target(), None);
    let facts = client.facts(&[]).await.unwrap();
    let findings = health::judge(&facts);
    let told = findings
        .iter()
        .find(|finding| finding.text.contains("firmware watch"));
    assert_eq!(told.unwrap().severity, health::Severity::Problem);
    assert_eq!(bench.sent(), before);
    assert!(bench.fake.state().firmware.harm.is_empty());
}

#[tokio::test]
async fn an_end_that_is_not_seen_stays_open() {
    let bench = Bench::new().await;
    bench.install_without_an_end().await;
    assert!(bench.memory().writing.is_some());
    all_is_refused(&bench).await;
    // Nobody but the user can make it forget that, and that does not help if it is the same switch.
    bench.client().forget_mac().unwrap();
    all_is_refused(&bench).await;
    // Watching does not stop anything, either.
    let mut client = bench.client();
    let error = client.watch_write(ready(()), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    bench.fake.state().firmware.ends = Ends::Finishes;
    let seen = client.watch_write(pending(), |_| {}).await.unwrap();
    assert!(matches!(seen, Watched::Ended(installed) if installed.written));
    assert_eq!(bench.end(), WriteEnd::Good);
    assert_eq!(bench.memory().writing, None);
    assert_eq!(bench.sent(), INSTALLING);
    client.save_to_flash(false).await.unwrap();
    let seen = client.watch_write(pending(), |_| {}).await.unwrap();
    assert!(matches!(seen, Watched::Nothing { said } if said == "None, finished"));
}

#[tokio::test]
async fn a_write_is_over_after_a_restart() {
    // Its clock goes back to when the settings were saved, which is before the write or after it.
    for saved in [false, true] {
        let bench = Bench::new().await;
        bench.install_without_an_end().await;
        if saved {
            bench.fake.state().web_page_saves();
        }
        bench.let_pass(2 * 3600);
        bench.pull_plug();
        // While it says that it is at it, that counts more.
        bench.fake.state().firmware.status = "Image Writing".to_owned();
        let error = bench.client().restart(|_| {}).await.unwrap_err();
        assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
        bench.fake.state().firmware.status = "None".to_owned();
        // What ended then is another one.
        bench.fake.state().firmware.finish = saved;
        let status = bench.client().firmware_status().await.unwrap();
        assert_eq!(status.memory.writing, None, "{saved}");
        assert_eq!(status.memory.foreign.is_some(), saved);
        let ports = [PortId::Physical(1)].into();
        bench.client().clear_counters(&ports).await.unwrap();
        let written = bench.memory().written.unwrap();
        assert_eq!(written.end, Some(WriteEnd::Restarted));
        assert!(written.event.restarted);
    }
}

/// What the switch says after a restart is about somebody else's write, and what it shows is the beginning of the file.
#[tokio::test]
async fn the_end_of_a_later_write_by_somebody_else_is_not_the_own_one() {
    for (goes_on, is_killed, up, is_certain) in [
        (false, true, 600, true),
        (true, true, 600, true),
        (false, true, 7200, false),
        (false, false, 600, false),
    ] {
        let bench = Bench::new().await;
        let mut client = bench.client();
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(3600);
        bench.fake.state().firmware.write_time = Duration::from_secs(60);
        let mut install = Box::pin(bench.install());
        tokio::select! {
            installed = &mut install => panic!("{installed:?}"),
            () = bench.until_writing() => {}
        }
        bench.let_pass(20);
        // The computer can sleep in the meantime, so that the run goes on later.
        bench.pull_plug_for(up);
        let expected = bench.memory().writing.unwrap().expected;
        let header = Shown {
            version: expected.version.unwrap(),
            size: expected.size.unwrap(),
            created: expected.created.unwrap(),
        };
        bench.fake.state().firmware.put(2, header);
        bench.fake.state().firmware.harm.clear();
        bench.write_elsewhere(1, "1.00.16");
        if goes_on {
            bench.fake.state().firmware.status = "Image Writing".to_owned();
        }
        let error = if is_killed {
            drop(install);
            let watch = client.watch_write(pending(), |said| {
                if said.contains("Image Writing") {
                    bench.fake.state().firmware.status = "None".to_owned();
                }
            });
            watch.await.unwrap_err()
        } else {
            install.await.unwrap_err()
        };
        assert!(matches!(error, Error::FirmwareWrite { .. }), "{error}");
        match bench.end() {
            WriteEnd::Restarted => assert!(is_certain),
            WriteEnd::Unclear(_) => assert!(!is_certain),
            end => panic!("{end}"),
        }
        client.firmware_status().await.unwrap();
        assert!(bench.memory().foreign.is_some());
        let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("did not end well"), "{error}");
        client.restart(|_| {}).await.unwrap();
    }
}

/// Nobody looked before the switch was up for as long as before.
#[tokio::test]
async fn a_restart_that_cannot_be_noticed_can_be_told() {
    let bench = Bench::new().await;
    bench.install_without_an_end().await;
    let mut client = bench.client();
    let error = client.trust(PartitionId::One).await.unwrap_err();
    assert!(
        problems(&error).join("; ").contains("did not restart"),
        "{error}"
    );
    bench.let_pass(2 * 3600);
    bench.pull_plug_for(3 * UP);
    bench.fake.state().firmware.harm.clear();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    // Only what did start.
    let error = client.trust(PartitionId::Two).await.unwrap_err();
    assert!(
        problems(&error)[0].contains("not the active one"),
        "{error}"
    );
    let plan = client.plan_trust(PartitionId::One).await.unwrap();
    assert!(plan.is_possible(), "{:?}", plan.problems);
    assert!(bench.memory().writing.is_some());
    client.trust(PartitionId::One).await.unwrap();
    assert_eq!(bench.memory().writing, None);
    // What was being written is not good.
    assert_eq!(bench.end(), WriteEnd::Restarted);
    client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    bench.fake.state().firmware.ends = Ends::Finishes;
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, None);
    bench.install().await.unwrap();
    bench.unharmed();
}

/// As when the run was killed between noting what it does and doing it.
#[tokio::test]
async fn a_write_that_never_began_is_not_waited_for_for_ever() {
    let bench = Bench::new().await;
    bench.remember_writing(some_record());
    let mut client = bench.client();
    let error = client.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    let error = client.watch_write(pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareWrite { .. }), "{error}");
    assert!(matches!(bench.end(), WriteEnd::Unclear(_)));
    client.save_to_flash(false).await.unwrap();
}

/// This computer's does not make time pass, if the uptime does not say so.
#[tokio::test]
async fn a_write_is_waited_for_whatever_the_clocks_say() {
    for (ago, uptime) in [(7200, UP), (7200, 2 * UP)] {
        let bench = Bench::new().await;
        let mut record = some_record();
        record.event.when.unix_time = now() - ago;
        record.event.when.uptime_s = uptime;
        bench.remember_writing(record);
        let mut client = bench.with_timing(|timing| timing.write_limit = Duration::from_secs(60));
        let watch = client.watch_write(pending(), |_| {});
        let ended = tokio::time::timeout(Duration::from_millis(500), watch).await;
        assert!(ended.is_err(), "{ago} {uptime}");
        let error = bench.client().restart(|_| {}).await.unwrap_err();
        assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
        bench.unharmed();
    }
}

/// Another switch has nothing to do with it.
#[tokio::test]
async fn a_write_only_blocks_its_own_switch() {
    let bench = Bench::new().await;
    let mac = support::OTHER_SWITCH_MAC.parse().unwrap();
    let record = WriteRecord {
        mac,
        ..some_record()
    };
    bench.remember_writing(record.clone());
    // It can be changed, and get firmware.
    bench.client().save_to_flash(false).await.unwrap();
    let status = bench.client().firmware_status().await.unwrap();
    assert_eq!(status.memory, bench.fresh);
    bench.install().await.unwrap();
    // And the other one's is still open.
    let memory = bench.store().firmware_of(mac).unwrap();
    assert_eq!(memory.writing, Some(record));
}

/// Some hours ago, for a write of which this switch knows nothing. An earlier version of this tool also had an own start.
fn some_record() -> WriteRecord {
    let shown = json!({"version": "IMG-1.00.16", "size": 20_754_097, "created": "2026/4/8_11:36"});
    serde_json::from_value(json!({
        "mac": SWITCH_MAC, "partition": 2, "version": "1.00.17", "sha256": "", "unix_time": now() - 10_000,
        "uptime_s": UP - 10_000, "own_start": 5, "before": {"active": 1, "first": shown, "second": shown}, "expected": {},
    }))
    .unwrap()
}

#[tokio::test]
async fn switches_are_updated_one_after_the_other() {
    let mut bench = Bench::new().await;
    let others = tempfile::tempdir().unwrap();
    let store = Store::open(others.path(), "switch2").unwrap();
    let mac = support::OTHER_SWITCH_MAC.parse().unwrap();
    let change = |writing: Option<WriteRecord>| {
        store
            .update_firmware(mac, |memory| memory.writing = writing)
            .unwrap();
    };
    let begin = || change(Some(some_record()));
    begin();
    bench.options.others = vec![OtherSwitch {
        key: "switch2".to_owned(),
        store: store.clone(),
        mac: None,
    }];
    let error = bench.install().await.unwrap_err();
    assert!(problems(&error)[0].contains("switch2"), "{error}");
    assert!(untouched(&bench.fake.state()));
    // Another run began with that one while the file was uploaded here.
    change(None);
    let error = bench
        .install_until(pending(), |said| {
            if said.contains("check the file") {
                begin();
            }
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("of switch2"), "{error}");
    not_written(&bench);
}

/// With any run of this user, whichever switch it is about.
#[tokio::test]
async fn one_run_installs_firmware_at_a_time() {
    let one = Bench::new().await;
    let other = Bench::new().await;
    one.fake.state().firmware.write_time = Duration::from_millis(400);
    // The same user, so the same directory.
    let mut second = other
        .fake
        .client()
        .with_store(Store::open(one.directory.path(), "switch2").unwrap());
    second.save_to_flash(false).await.unwrap();
    let late = async {
        one.until_writing().await;
        let file = other.file();
        second
            .install(&file, &other.options, |_| Ok(()), pending(), |_| {})
            .await
    };
    let (installed, refused) = tokio::join!(one.install(), late);
    installed.unwrap();
    let error = refused.unwrap_err();
    assert!(problems(&error)[0].contains("another run"), "{error}");
    assert!(other.fake.state().firmware.uploads.is_empty());
}

#[tokio::test]
async fn a_partition_is_chosen_and_read_back() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    let done = client.activate(PartitionId::Two, |_| {}).await.unwrap();
    assert!(done.sent);
    assert_eq!(done.partitions.active, Some(PartitionId::Two));
    assert_eq!(
        bench.sent(),
        [r#"PATCH /api/system/firmware/advanced {"activePartition":2}"#]
    );
    let activated = bench.memory().activated.unwrap();
    assert!(activated.seen && activated.partition == PartitionId::Two);
    // Nothing restarted.
    assert_eq!(bench.fake.state().firmware.running, 1);
    // Nothing is sent if there is nothing to do.
    let again = client.activate(PartitionId::Two, |_| {}).await.unwrap();
    assert!(!again.sent && bench.sent().len() == 1);
    // What runs is not what is active now, so nothing can be written.
    let error = bench.install().await.unwrap_err();
    assert!(
        problems(&error)[0].contains("chosen since the last start"),
        "{error}"
    );
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    assert!(bench.install().await.is_err());
    assert_eq!(bench.sent().len(), 2);
}

#[tokio::test]
async fn choosing_a_partition_is_checked() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().lies.insert(ADVANCED.to_owned());
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(error.to_string().contains("but 1"), "{error}");
    // It was sent, so it may still happen.
    assert!(bench.memory().activated.is_some());

    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().refuses.insert(ADVANCED.to_owned(), 4309);
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(error.to_string().contains("code 4309"), "{error}");
    assert_eq!(bench.memory().activated, None);

    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().loses_answers = 1;
    assert!(
        client
            .activate(PartitionId::Two, |_| {})
            .await
            .unwrap()
            .sent
    );
    assert_eq!(bench.sent().len(), 1);

    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().firmware.status = "Image Writing".to_owned();
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("is writing"), "{error}");
    assert!(untouched(&bench.fake.state()));
}

/// The whole way: write, choose, restart, look, and back.
#[tokio::test]
async fn new_firmware_is_started_and_verified() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    // Not before the restart.
    let early = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!early.is_good());
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.version, "v1.00.17");
    assert_eq!(
        client.system().await.unwrap().firmware.as_deref(),
        Some("v1.00.17")
    );
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(found.is_good(), "{:?}", found.problems);
    assert_eq!(found.runs_from, Some(PartitionId::Two));
    assert_eq!(found.way_back, Some(PartitionId::One));
    assert!(found.differences.unwrap().is_empty());
    assert_eq!(bench.memory().verified.unwrap().partition, PartitionId::Two);
    // The old one is the way back, and has to stay for days.
    let newer = inspect(&Firmware::version("1.00.18"));
    let plan = client.plan_install(&newer, &bench.options).await.unwrap();
    let kinds: Vec<_> = plan.problems.iter().map(|problem| problem.kind).collect();
    assert_eq!(kinds, [ProblemKind::TooEarly], "{:?}", plan.problems);
    bench.let_pass(2 * 86400);
    assert!(
        !client
            .plan_install(&newer, &bench.options)
            .await
            .unwrap()
            .is_possible()
    );
    bench.let_pass(2 * 86400);
    let plan = client.plan_install(&newer, &bench.options).await.unwrap();
    assert!(plan.is_possible(), "{:?}", plan.problems);
    assert_eq!(plan.partition, Some(PartitionId::One));
    // And back.
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(found.is_good(), "{:?}", found.problems);
    assert_eq!(found.status.version.as_deref(), Some("v1.00.16"));
    assert!(bench.fake.state().firmware.harm.is_empty());
}

#[tokio::test]
async fn what_is_wrong_after_a_start_is_told() {
    type Knob = fn(&mut State);
    let knobs: [(&str, Knob); 5] = [
        ("the settings are not what was saved", |s| {
            s.set("/stp", "", "protocol", json!("mstp"));
        }),
        ("partition 1, which is active, has", |s| {
            s.firmware.version = "v1.00.17".to_owned();
        }),
        ("no link", |s| s.pull_cable("1")),
        ("the log says", |s| {
            s.log_message = Some("Configuration restoration failed.".to_owned());
        }),
        ("spanning tree", |s| {
            s.set("/stp", "", "enable", json!(false));
        }),
    ];
    for (text, knob) in knobs {
        let bench = Bench::new().await;
        knob(&mut bench.fake.state());
        let found = bench.client().verify_firmware(None, &[]).await.unwrap();
        let all = found.problems.join("; ");
        assert!(all.contains(text), "{text}: {all}");
        assert_eq!(bench.memory().verified, None, "{text}");
        assert!(untouched(&bench.fake.state()));
    }
    // With settings from a file, which have to be of this switch.
    let bench = Bench::new().await;
    let mut client = bench.client();
    let mut saved = client.snapshot().await.unwrap();
    assert!(
        client
            .verify_firmware(Some(&saved), &[])
            .await
            .unwrap()
            .is_good()
    );
    saved.mac = Some(support::OTHER_SWITCH_MAC.parse().unwrap());
    let found = client.verify_firmware(Some(&saved), &[]).await.unwrap();
    assert!(found.problems[0].contains("not of this switch"));
    // Without any, it cannot be told.
    let fresh = tempfile::tempdir().unwrap();
    let found = fresh_client(&bench, fresh.path())
        .verify_firmware(None, &[])
        .await
        .unwrap();
    assert!(
        found.problems[0].contains("--settings"),
        "{:?}",
        found.problems
    );
}

fn fresh_client(bench: &Bench, directory: &Path) -> Switch {
    bench.fake.client_in(directory)
}

/// With a password that it does not have any more, as the saved settings are lost. The address can be the one of before.
#[tokio::test]
async fn a_start_with_the_password_of_the_factory_is_explained() {
    let bench = Bench::older().await;
    {
        let mut state = bench.fake.state();
        state.firmware.older.loses_settings = true;
        state.firmware.older.forgets_password = true;
    }
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    let restarted = client.restart(|_| {}).await.map(drop);
    // Nothing more is needed to find out what may be so.
    let mut another = bench.client();
    let verified = another.verify_firmware(None, &[]).await.map(drop);
    for error in [restarted.unwrap_err(), verified.unwrap_err()] {
        let Error::NotChecked { what, source } = &error else {
            panic!("{error}");
        };
        assert!(what.contains("WITH THE SETTINGS OF THE FACTORY"), "{what}");
        assert!(
            matches!(**source, Error::PasswordRejected { .. }),
            "{source}"
        );
    }
    let login = Login {
        user: USER.to_owned(),
        password: Password::new(FACTORY_PASSWORD),
    };
    let timing = Timing::for_tests();
    let mut client = Switch::with_timing("switch", bench.fake.route(), Some(login), timing)
        .unwrap()
        .allow_changes()
        .with_store(bench.store());
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!found.is_good());
    assert_eq!(found.shown, Some(PartitionId::Two));
    assert!(found.is_certain);
    assert_eq!(found.way_back, Some(PartitionId::One));
    bench.let_pass(3600);
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap_err();
    // It is all as before.
    let found = bench.looks_good().await;
    assert_eq!(found.runs_from, Some(PartitionId::One));
    assert_eq!(bench.fake.state().saves, 1);
    bench.unharmed();
}

/// That it was good at first does not mean that a later start is.
#[tokio::test]
async fn a_later_start_of_an_older_version_is_explained_as_well() {
    for saves in [false, true] {
        let bench = Bench::older().await;
        let mut client = bench.client();
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.looks_good().await;
        // Who stays with it saves with it. Nothing older than that runs then.
        if saves {
            client.save_unverified_to_flash(false).await.unwrap();
        }
        bench.fake.state().dead = true;
        let error = client.firmware_status().await.unwrap_err();
        let is_explained = matches!(error, Error::NotChecked { .. });
        assert_eq!(is_explained, !saves, "{error}");
        bench.fake.state().dead = false;
        client.activate(PartitionId::One, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.looks_good().await;
        bench.fake.state().dead = true;
        let error = client.firmware_status().await.unwrap_err();
        assert!(!matches!(error, Error::NotChecked { .. }), "{error}");
    }
}

/// A newer version can do the same. But a switch that is there needs no such explanation.
#[tokio::test]
async fn only_a_switch_that_is_not_there_after_another_start_is_explained() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().restarts = false;
    for installs in [false, true] {
        if installs {
            bench.install().await.unwrap();
            client.activate(PartitionId::Two, |_| {}).await.unwrap();
        }
        let error = client.restart(|_| {}).await.unwrap_err();
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");
        bench.fake.state().dead = true;
        let error = client.firmware_status().await.unwrap_err();
        let is_explained = matches!(error, Error::NotChecked { .. });
        assert_eq!(is_explained, installs, "{error}");
        bench.fake.state().dead = false;
    }
    // It goes down, and stays so.
    bench.fake.state().restarts = true;
    bench.fake.state().restart_looks = 1_000_000;
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::NotChecked { .. }), "{error}");
    let text = error.to_string();
    assert!(text.contains("partition 2, with version 1.00.17"), "{text}");
}

/// Both partitions use the same settings. Who stays with the older version can insist.
#[tokio::test]
async fn settings_that_a_newer_version_saved_are_not_replaced() {
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    for verified in [false, true] {
        if verified {
            let found = bench.looks_good().await;
            assert!(found.saved_by_newer);
            assert_eq!(found.newer, Some(PartitionId::One));
        }
        let error = client.save_to_flash(false).await.unwrap_err();
        assert!(
            matches!(error, Error::FirmwareOlder { is_lost: false, .. }),
            "{error}"
        );
    }
    assert_eq!(bench.fake.state().saves, 1);
    client.save_unverified_to_flash(false).await.unwrap();
    client.save_to_flash(false).await.unwrap();
    assert!(!bench.looks_good().await.saved_by_newer);
    // The other way around, nothing is different from before.
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = bench.looks_good().await;
    assert_eq!((found.saved_by_newer, found.newer), (false, None));
    client.save_to_flash(false).await.unwrap();
}

/// What was there before counts as newer then, and needs no flag.
#[tokio::test]
async fn going_back_needs_no_write() {
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.looks_good().await;
    let mut options = InstallOptions::default();
    for (version, told) in [("1.00.16", true), ("1.00.15", false), ("1.00.17", false)] {
        options.allowed.older = version == "1.00.15";
        let file = inspect(&Firmware::version(version));
        let plan = client.plan_install(&file, &options).await.unwrap();
        assert_eq!(plan.partition, Some(PartitionId::One));
        // It is what can be gone back to, so it is not overwritten so soon.
        let kinds: Vec<_> = plan.problems.iter().map(|problem| problem.kind).collect();
        assert_eq!(kinds, [ProblemKind::TooEarly], "{:?}", plan.problems);
        let command = "`firmware activate 1 --yes --i-know -s switch`";
        let is_told = plan.notes.iter().any(|note| note.contains(command));
        assert_eq!(is_told, told, "{version}: {:?}", plan.notes);
        // One that is newer than what runs can be older than what it overwrites.
        assert_eq!(!plan.risks.is_empty(), version == "1.00.15", "{version}");
    }
}

/// The way back, and the version that saved the settings, count as well as the one that runs.
#[tokio::test]
async fn what_is_older_than_the_way_back_is_only_written_if_that_is_said() {
    let mut bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.looks_good().await;
    bench.let_pass(4 * 86400);
    bench.looks_good().await;
    for (version, same, older, possible) in [
        ("1.00.15", false, false, false),
        ("1.00.15", true, false, false),
        ("1.00.15", false, true, true),
        // One does not mean the other.
        ("1.00.14", true, false, false),
        ("1.00.14", false, true, false),
        ("1.00.14", true, true, true),
        ("1.00.16", false, false, true),
        ("1.00.17", false, false, true),
    ] {
        bench.options.allowed.same = same;
        bench.options.allowed.older = older;
        let file = inspect(&Firmware::version(version));
        let plan = client.plan_install(&file, &bench.options).await.unwrap();
        assert_eq!(plan.partition, Some(PartitionId::One));
        let is_possible = plan.is_possible();
        assert_eq!(is_possible, possible, "{version}: {:?}", plan.problems);
        let is_older = version < "1.00.16";
        let mut kinds = plan.problems.iter().map(|problem| problem.kind);
        let refused = kinds.any(|kind| kind == ProblemKind::Older);
        assert_eq!(refused, is_older && !older, "{version}");
        // All that can go wrong is told, whatever runs.
        let risks = plan.risks.join("; ");
        for risk in [
            "the 1.00.16 in partition 1",
            "settings of the factory",
            "reset the saved ones",
            "security",
            "the boot loader chooses",
        ] {
            assert_eq!(risks.contains(risk), is_older, "{version}, {risk}: {risks}");
        }
    }
    bench.options = InstallOptions::default();
    bench.firmware = Firmware::version("1.00.15");
    let error = bench.install().await.unwrap_err();
    assert!(problems(&error)[0].contains("--older-version"), "{error}");
    assert_eq!(bench.fake.state().firmware.written.len(), 1);
    // Who stays with the older version gives up what was saved, and still not the way back.
    client.save_unverified_to_flash(false).await.unwrap();
    let plan = client.plan_install(&bench.file(), &bench.options).await;
    assert!(!plan.unwrap().is_possible());
    bench.unharmed();
}

/// Also if what is overwritten is older, as after a write by somebody else.
#[tokio::test]
async fn what_is_older_than_what_saved_the_settings_is_only_written_if_that_is_said() {
    let mut bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.looks_good().await;
    bench.write_elsewhere(1, "1.00.13");
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(4 * 86400);
    bench.looks_good().await;
    bench.firmware = Firmware::version("1.00.15");
    for allowed in [false, true] {
        bench.options.allowed.older = allowed;
        let plan = client.plan_install(&bench.file(), &bench.options).await;
        let plan = plan.unwrap();
        assert_eq!(plan.partition, Some(PartitionId::One));
        assert_eq!(plan.is_possible(), allowed, "{:?}", plan.problems);
        assert!(
            plan.risks[0].contains("the 1.00.16 that saved the settings"),
            "{:?}",
            plan.risks
        );
    }
    bench.unharmed();
}

/// Its old contents are shown until the end.
#[tokio::test]
async fn a_partition_that_is_being_written_is_not_called_the_way_back() {
    let says_so = |found: &FirmwareVerification| {
        let mut notes = found.notes.iter();
        notes.any(|note| note.contains("1 is the way back"))
    };
    // By this tool, after it ran once.
    let mut bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.looks_good().await;
    bench.let_pass(4 * 86400);
    bench.firmware = Firmware::version("1.00.17");
    bench.options = InstallOptions::default();
    bench.install_without_an_end().await;
    let writing = bench.memory().writing.unwrap();
    assert_eq!(writing.partition, PartitionId::One);
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!says_so(&found), "{:?}", found.notes);
    assert_eq!(found.way_back, None);
    // With the web page, as somebody may do to go back.
    for status in [
        "Image Erasing",
        "Image Writing",
        "Upgrade Success",
        "Downloading",
    ] {
        let bench = Bench::older().await;
        let mut client = bench.client();
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.looks_good().await;
        bench.fake.state().firmware.status = status.to_owned();
        let found = client.verify_firmware(None, &[]).await.unwrap();
        assert!(!says_so(&found), "{status}: {:?}", found.notes);
        assert_eq!(found.way_back, None);
    }
}

/// It saved nothing, and cannot have what the newer one lost.
#[tokio::test]
async fn the_older_version_is_no_way_back_for_lost_settings() {
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, Some(PartitionId::One));
    {
        let mut state = bench.fake.state();
        state.firmware.older.loses_settings = true;
        state.firmware.older.resets_saved = true;
    }
    client.restart(|_| {}).await.unwrap();
    let back = |found: &FirmwareVerification| {
        let mut problems = found.problems.iter();
        problems.any(|text| text.contains("Go back to partition"))
    };
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(back(&found) && found.way_back == Some(PartitionId::One));
    // Once it is chosen, only a restart is needed.
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!(found.way_back, Some(PartitionId::One), "{found:?}");
    let all = found.problems.join("; ");
    assert!(!all.contains("Go back to partition 2"), "{all}");
    client.restart(|_| {}).await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!back(&found), "{:?}", found.problems);
    assert_eq!(found.way_back, None);
}

/// Nor is a newer one, for what the one that saved them lost.
#[tokio::test]
async fn nobody_is_sent_to_and_fro_between_versions() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert!(bench.looks_good().await.way_back.is_some());
    // Version 1.00.17 loses the saved settings later.
    {
        let mut state = bench.fake.state();
        state.set("/system/settings", "", "systemContact", json!("factory"));
        state.web_page_saves();
    }
    client.restart(|_| {}).await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    let one = Some(PartitionId::One);
    assert_eq!((found.is_good(), found.way_back), (false, one));
    assert!(found.problems[0].contains("Go back to partition 1"));
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!((found.way_back, found.older_one), (None, None));
    let all = found.problems.join("; ");
    assert!(!all.contains("Go back to partition"), "{all}");
    assert!(all.contains("settings restore"), "{all}");
    // Once they are back, the other one is one again.
    let state = || bench.fake.state();
    state().set(
        "/system/settings",
        "",
        "systemContact",
        json!("Default Contact"),
    );
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, Some(PartitionId::Two));
}

/// Somebody may have written something until then.
#[tokio::test]
async fn what_is_said_some_time_after_a_start_may_be_about_a_write() {
    for late in [false, true] {
        let bench = Bench::older().await;
        {
            let mut state = bench.fake.state();
            state.firmware.older.says = Some("Upgrade Fail");
            state.restart_looks = 20;
        }
        let mut client = bench.client();
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        let passes = async {
            while bench.fake.state().firmware.running == 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            if late {
                bench.fake.state().let_pass(100);
            }
        };
        let (restarted, ()) = tokio::join!(client.restart(|_| {}), passes);
        restarted.unwrap();
        client.verify_firmware(None, &[]).await.unwrap();
        assert_eq!(bench.memory().foreign.is_some(), late);
    }
}

/// Nothing is known about another version than the one that was good, also if this tool did nothing, or cannot tell.
#[tokio::test]
async fn settings_are_not_saved_if_another_version_may_have_lost_them() {
    for (other, unknown, refused) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
    ] {
        let bench = Bench::new().await;
        bench.change_memory(|memory| *memory = FirmwareMemory::default());
        let mut client = bench.client();
        bench.looks_good().await;
        {
            let mut state = bench.fake.state();
            state.set("/system/settings", "", "systemContact", json!("factory"));
            state.web_page_saves();
            if other {
                state.firmware.put(2, Shown::version("1.00.17"));
                state.firmware.active = 2;
            }
        }
        bench.pull_plug();
        if unknown {
            let mut state = bench.fake.state();
            state.odd_names.insert("/system/firmware".to_owned());
        }
        let saved = client.save_to_flash(false).await;
        assert_eq!(saved.is_err(), refused, "{saved:?}");
        if let Err(error) = saved {
            assert!(matches!(error, Error::FirmwareUnverified { .. }), "{error}");
        }
    }
}

/// It saved nothing here.
#[tokio::test]
async fn what_another_switch_saved_does_not_count() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    let version = |text: &str| trendnet_teg3102ws_config::firmware::Version::parse(text);
    for (mac, saved_by) in [
        (SWITCH_MAC, version("1.00.99")),
        ("02:00:00:00:00:09", None),
    ] {
        bench
            .store()
            .update(|memory| {
                let saved = memory.saved.as_mut().unwrap();
                saved.firmware = Some("v1.00.99".to_owned());
                saved.mac = Some(mac.parse().unwrap());
            })
            .unwrap();
        assert_eq!(client.saved_by().unwrap(), saved_by);
        let status = client.firmware_status().await.unwrap();
        assert_eq!(status.saved_by(), saved_by);
    }
}

/// What both show now need not be what they had when it started.
#[tokio::test]
async fn what_somebody_changed_there_and_back_proves_nothing() {
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    bench.write_elsewhere(1, "1.00.14");
    client.verify_firmware(None, &[]).await.unwrap();
    bench.pull_plug();
    client.verify_firmware(None, &[]).await.unwrap();
    bench.write_elsewhere(1, "1.00.16");
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!(bench.fake.state().firmware.running, 1);
    assert!(!found.is_certain, "{found:?}");
    // A start that this tool made shows what both have.
    client.restart(|_| {}).await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    let one = Some(PartitionId::One);
    assert_eq!((found.shown, found.is_certain), (one, true));
}

/// Whatever words the older version has for the partitions, and whoever started it.
#[tokio::test]
async fn a_start_that_nobody_saw_into_other_words_can_be_left() {
    for passed in [600, 2 * UP] {
        let bench = Bench::older().await;
        bench.fake.state().firmware.older.shows_otherwise = true;
        let mut client = bench.client();
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        bench.pull_plug_for(passed);
        let found = client.verify_firmware(None, &[]).await.unwrap();
        let all = found.problems.join("; ");
        assert!(!all.contains("neither is known to start"), "{all}");
        let one = Some(PartitionId::One);
        assert_eq!(found.way_back, one, "{passed}: {found:?}");
        client.activate(PartitionId::One, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        let found = bench.looks_good().await;
        assert_eq!(found.runs_from, one);
        bench.unharmed();
    }
    // Other words of the same version are other contents.
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    let mut other = Shown::version("1.00.16");
    other.created = "2026/5/9_11:36".to_owned();
    bench.fake.state().firmware.put(1, other);
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("neither is known"), "{error}");
}

/// What an older version says all the time is about no write, whoever says what starts.
#[tokio::test]
async fn words_that_are_not_known_do_not_make_the_way_back_bad() {
    let bench = Bench::older().await;
    bench.fake.state().firmware.older.says = Some("Upgrade Fail");
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.pull_plug();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!found.is_good());
    // It is told as far as the switch tells.
    let two = Some(PartitionId::Two);
    assert_eq!((found.shown, found.is_certain), (two, false));
    assert!(!bench.memory().foreign.unwrap().certain);
    // It stops saying that.
    bench.fake.state().firmware.older.says = None;
    bench.pull_plug_for(3 * UP);
    client.trust(PartitionId::Two).await.unwrap();
    assert_eq!(bench.memory().failed, None);
    let found = client.verify_firmware(None, &[]).await.unwrap();
    let all = found.notes.join("; ");
    assert!(all.contains("`firmware activate 1 "), "{all}");
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = bench.looks_good().await;
    assert_eq!(found.runs_from, Some(PartitionId::One));
    // Nor does a start from either, also if it does not say that any more.
    for partition in PartitionId::ALL {
        let bench = Bench::older().await;
        bench.fake.state().firmware.older.says = Some("Upgrade Fail");
        let mut client = bench.client();
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        bench.pull_plug();
        client.verify_firmware(None, &[]).await.unwrap();
        client.activate(partition, |_| {}).await.unwrap();
        bench.fake.state().firmware.older.says = None;
        client.restart(|_| {}).await.unwrap();
        assert_eq!(bench.memory().failed, None, "{partition}");
        let found = bench.looks_good().await;
        assert_eq!(found.runs_from, Some(partition));
        client.activate(partition.other(), |_| {}).await.unwrap();
    }
    // One that was seen to say that nothing goes on is about a write, also after a start that nobody saw.
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.pull_plug();
    bench.looks_good().await;
    bench.fail_elsewhere(1, "1.00.16");
    client.verify_firmware(None, &[]).await.unwrap();
    assert!(bench.memory().foreign.unwrap().certain);
    // So is one that this tool saw start.
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.fail_elsewhere(1, "1.00.16");
    client.verify_firmware(None, &[]).await.unwrap();
    assert!(bench.memory().foreign.unwrap().certain);
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let failed = bench.memory().failed.unwrap();
    assert_eq!(failed.partition, PartitionId::One);
    let error = client.activate(PartitionId::One, |_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("Write it again"), "{error}");
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!((found.way_back, found.older_one), (None, None));
}

/// What the switch shows may be what was uploaded, and not what started.
#[tokio::test]
async fn what_runs_is_not_told_from_what_may_have_been_written_since() {
    // Nothing started since this tool wrote it.
    let bench = Bench::older().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!((found.shown, found.is_certain), (None, false));
    // It started, and then, somebody else may have written something.
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let two = Some(PartitionId::Two);
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!((found.shown, found.is_certain), (two, true));
    bench.write_elsewhere(1, "1.00.15");
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!((found.shown, found.is_certain), (None, false));
    assert_eq!((found.runs_from, found.way_back), (None, None));
    assert!(
        found
            .notes
            .iter()
            .any(|note| note.contains("1 was never seen to start")),
        "{:?}",
        found.notes
    );
    // That shows what was there when it started.
    bench.write_elsewhere(1, "1.00.16");
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!((found.shown, found.is_certain), (two, true));
    assert_eq!((found.runs_from, found.way_back), (None, None));
    // Without a memory, it is what the switch shows, and no more.
    let fresh = tempfile::tempdir().unwrap();
    bench.fake.state().firmware.finish = false;
    let found = fresh_client(&bench, fresh.path())
        .verify_firmware(None, &[])
        .await
        .unwrap();
    assert_eq!((found.shown, found.is_certain), (two, false));
}

/// Somebody else may be at it, with the web page or another computer.
#[tokio::test]
async fn a_switch_that_says_that_it_writes_is_not_restarted() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().firmware.status = "Image Writing".to_owned();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    let error = client.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    assert!(untouched(&bench.fake.state()));
    // One that is too busy to tell may be just that, whatever it answers.
    bench.fake.state().firmware.status = "None".to_owned();
    for status in [Some(401), Some(403), Some(404), Some(500), Some(503), None] {
        {
            let mut state = bench.fake.state();
            state.firmware.upgrade_status_fails = status;
            state.firmware.does_not_tell = status.is_none();
        }
        assert!(client.restart(|_| {}).await.is_err(), "{status:?}");
        assert!(client.save_to_flash(false).await.is_err(), "{status:?}");
        assert!(untouched(&bench.fake.state()));
    }
    let odd = "/system/firmware/upgrade_status".to_owned();
    bench.fake.state().firmware.does_not_tell = false;
    bench.fake.state().odd_names.insert(odd);
    client.restart(|_| {}).await.unwrap_err();
    assert!(untouched(&bench.fake.state()));
}

#[tokio::test]
async fn a_write_of_somebody_else_after_one_of_this_tool_is_noticed() {
    let bench = Bench::new().await;
    bench.install().await.unwrap();
    // A page with the same file, which suggests the active partition.
    bench.fake.state().firmware.write_time = Duration::from_secs(60);
    bench.begin_elsewhere(1);
    assert_eq!(
        bench.fake.state().firmware.show_upgrade(),
        json!({"upgradeFinish": false, "upgradeStatus": "Image Erasing"})
    );
    let mut client = bench.client();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    let error = client.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("is writing"), "{error}");
    assert_eq!(bench.sent(), INSTALLING);
    assert!(bench.memory().foreign.is_some() && bench.memory().trusted.is_none());
    bench.unharmed();
}

/// A text that says that it goes on counts more than that it is finished.
#[tokio::test]
async fn a_write_that_is_finished_and_goes_on_has_no_end() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.ends = Ends::FinishesAs("Image Writing");
    let error = bench
        .with_timing(|timing| timing.write_limit = Duration::from_millis(500))
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    assert!(bench.memory().writing.is_some());
    assert!(bench.client().restart(|_| {}).await.is_err());
}

/// Both partitions have the same version today, so that nothing shows which one runs but what this tool saw.
#[tokio::test]
async fn a_choice_on_the_web_page_is_noticed() {
    // Before or after somebody looked whether all is good, and whatever else was asked in between.
    for verified in [false, true] {
        let bench = Bench::new().await;
        if verified {
            let found = bench.client().verify_firmware(None, &[]).await.unwrap();
            assert!(found.is_good(), "{:?}", found.problems);
            assert_eq!(found.runs_from, Some(PartitionId::One));
        }
        bench.fake.state().firmware.active = 2;
        let error = bench.install().await.unwrap_err();
        let problems = problems(&error).join("; ");
        assert!(
            problems.contains("partition 2, which is active, is not known to start"),
            "{problems}"
        );
        assert!(untouched(&bench.fake.state()));
        // Looking once more does not make it known.
        let found = bench.client().verify_firmware(None, &[]).await.unwrap();
        assert_eq!(found.runs_from, None);
        assert!(found.notes.iter().any(|note| note.contains("not known")));
        bench.install().await.unwrap_err();
        bench.unharmed();
        // Back again, what runs is active.
        bench.fake.state().firmware.active = 1;
        bench.install().await.unwrap();
        bench.unharmed();
    }
}

/// A switch that this tool did not see start may run either.
#[tokio::test]
async fn nothing_is_installed_before_a_start_was_seen() {
    // The choice was made before this tool was used for the first time, or between a start and another one.
    for restarted in [false, true] {
        let bench = Bench::new().await;
        if restarted {
            bench.fake.state().power_cycle();
            bench.fake.state().uptime_base = UP / 2;
        } else {
            bench.change_memory(|memory| *memory = FirmwareMemory::default());
        }
        let error = bench.install().await.unwrap_err();
        let problems = problems(&error).join("; ");
        assert!(problems.contains("`restart --yes -s switch`"), "{problems}");
        assert!(untouched(&bench.fake.state()));
        bench.client().verify_firmware(None, &[]).await.unwrap();
        bench.install().await.unwrap_err();
        // This tool restarts it, and lets it run for a while.
        bench.client().restart(|_| {}).await.unwrap();
        assert!(bench.install().await.is_err());
        bench.let_pass(2 * 3600);
        bench.install().await.unwrap();
        bench.unharmed();
    }
}

/// The version that runs does not say more than that then, as another one may be shown for the one that it is from.
#[tokio::test]
async fn versions_that_somebody_else_wrote_show_nothing_before_a_start() {
    let bench = Bench::new().await;
    bench.change_memory(|memory| *memory = FirmwareMemory::default());
    bench.fake.state().firmware.active = 2;
    bench.fake.state().power_cycle();
    {
        // It runs partition 2, which somebody writes, and then goes back to 1.
        let mut state = bench.fake.state();
        state.uptime_base = UP / 2;
        state.firmware.shown[1] = Shown::version("1.00.17");
        state.firmware.active = 1;
    }
    let found = bench.client().verify_firmware(None, &[]).await.unwrap();
    assert!(
        found
            .notes
            .iter()
            .any(|note| note.contains("nothing can be installed")),
        "{:?}",
        found.notes
    );
    assert_eq!(bench.memory().trusted, None);
    let newer = inspect(&Firmware::version("1.00.18"));
    let mut client = bench.client();
    let plan = client.plan_install(&newer, &bench.options).await.unwrap();
    assert!(!plan.is_possible());
    assert_eq!(plan.partition, None);
}

/// Whoever installs with the web page does not have to do without this tool from then on. But nothing shows what starts.
#[tokio::test]
async fn what_somebody_else_installed_has_to_be_told_to_start() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    for partition in [1, 2] {
        bench.write_elsewhere(partition, "1.00.17");
    }
    bench.pull_plug();
    bench.let_pass(2 * 3600);
    bench.install_newer().await.unwrap_err();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let error = bench.install_newer().await.unwrap_err();
    let problems = problems(&error).join("; ");
    assert!(
        problems.contains("`firmware trust 1 --yes --i-know -s switch`"),
        "{problems}"
    );
    let found = bench.looks_good().await;
    assert_eq!(found.runs_from, None);
    client.trust(PartitionId::One).await.unwrap();
    // That is not a start.
    bench.install_newer().await.unwrap_err();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let installed = bench.install_newer().await.unwrap();
    assert_eq!(installed.partition, PartitionId::Two);
    bench.unharmed();
}

/// The one that is active can have been chosen while the switch was down.
#[tokio::test]
async fn a_start_with_another_choice_than_before_shows_nothing() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    client
        .restart(|said| {
            if said.contains("went down") {
                bench.fake.state().firmware.active = 2;
            }
        })
        .await
        .unwrap();
    assert_eq!(bench.memory().started, None);
    bench.let_pass(UP);
    bench.install().await.unwrap_err();
    bench.unharmed();
}

/// This computer's, which was an hour behind.
#[tokio::test]
async fn a_choice_is_not_forgotten_because_a_clock_was_set() {
    let bench = Bench::new().await;
    bench.fake.state().uptime_base = 600;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.let_pass(4800);
    bench.install().await.unwrap_err();
    bench.change_memory(|memory| make_older(memory, 3600));
    bench.install().await.unwrap_err();
    assert!(!bench.memory().activated.unwrap().event.restarted);
    bench.unharmed();
}

/// As when somebody thinks that it was replaced.
#[tokio::test]
async fn a_choice_is_not_forgotten_with_the_switch() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.forget_mac().unwrap();
    bench.client().save_to_flash(false).await.unwrap();
    let error = bench.install().await.unwrap_err();
    assert!(
        problems(&error)[0].contains("chosen since the last start"),
        "{error}"
    );
    bench.unharmed();
}

/// Whether the boot loader does so is not known. Others of the same maker do.
#[tokio::test]
async fn a_partition_that_did_not_start_is_not_taken_for_the_one_that_runs() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().firmware.does_not_start = Some(2);
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.running, 1);
    bench.let_pass(UP);
    // It looks like a start from partition 2.
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!(found.runs_from, None);
    assert!(
        found
            .notes
            .iter()
            .any(|note| note.contains("not known to start")),
        "{:?}",
        found.notes
    );
    let error = bench.install().await.unwrap_err();
    let problems = problems(&error).join("; ");
    assert!(
        problems.contains("`firmware activate 1 --yes --i-know -s switch`"),
        "{problems}"
    );
    // There is a way that needs nobody's word.
    let error = client.trust(PartitionId::Two).await.unwrap_err();
    assert!(
        error.to_string().contains("partition 1 is known to start"),
        "{error}"
    );
    bench.unharmed();
    // After going back, it is known again.
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(UP);
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!(found.runs_from, Some(PartitionId::One));
    bench.install().await.unwrap();
    bench.unharmed();
}

/// With another version, the one that runs tells.
#[tokio::test]
async fn a_new_version_that_did_not_start_is_noticed() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    bench.fake.state().firmware.does_not_start = Some(2);
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(4 * 86400);
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(
        found.problems[0].contains("did not start"),
        "{:?}",
        found.problems
    );
    bench.install().await.unwrap_err();
    bench.unharmed();
}

/// What runs may be the only thing that is left.
#[tokio::test]
async fn a_switch_of_which_both_partitions_changed_is_not_restarted() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.writes_both = true;
    let error = bench.install().await.unwrap_err();
    let text = error.to_string();
    assert!(text.contains("PARTITION 1 CHANGED"), "{text}");
    assert!(text.contains("DO NOT RESTART THE SWITCH"), "{text}");
    assert!(!text.contains("has to be restarted"), "{text}");
    assert!(matches!(bench.end(), WriteEnd::OtherChanged(_)));
    let mut client = bench.client();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("neither"), "{error}");
    for partition in PartitionId::ALL {
        let error = client.activate(partition, |_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("neither"), "{error}");
    }
    // The same if the switch says that it failed.
    assert_eq!(bench.sent(), INSTALLING);
    let bench = Bench::new().await;
    {
        let mut state = bench.fake.state();
        state.firmware.writes_both = true;
        state.firmware.ends = Ends::FinishesAs("Image Write Fail");
    }
    let error = bench.install().await.unwrap_err();
    assert!(error.to_string().contains("Image Write Fail"), "{error}");
    assert!(error.to_string().contains("DO NOT RESTART"), "{error}");
    assert!(bench.client().restart(|_| {}).await.is_err());
    // Somebody pulled the plug nevertheless, and something started.
    bench.let_pass(3600);
    bench.pull_plug();
    bench.client().restart(|_| {}).await.unwrap();
}

/// The page suggests to write the one that runs.
#[tokio::test]
async fn a_partition_that_somebody_else_wrote_since_is_noticed_before_a_restart() {
    let bench = Bench::new().await;
    bench.install().await.unwrap();
    bench.fake.state().firmware.shown[0] = Shown::version("1.00.17");
    let mut client = bench.client();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("neither"), "{error}");
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("neither"), "{error}");
    assert_eq!(bench.sent(), INSTALLING);
}

#[tokio::test]
async fn a_next_start_that_is_not_known_is_none_that_is_as_before() {
    let bench = Bench::new().await;
    let error = bench
        .install_until(pending(), |said| {
            if said.contains("reading the partitions") {
                bench.fake.state().firmware.active = 0;
            }
        })
        .await
        .unwrap_err();
    let text = error.to_string();
    assert!(text.contains("does not say any more"), "{text}");
    assert!(text.contains("IT IS NOT KNOWN WHICH PARTITION"), "{text}");
    assert_ne!(bench.end(), WriteEnd::Good);
    let mut client = bench.client();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("does not say"), "{error}");
    // Also after one that was good, or bad, or if something was chosen.
    for ends in [Ends::Finishes, Ends::FinishesAs("Image Write Fail")] {
        let bench = Bench::new().await;
        bench.fake.state().firmware.ends = ends;
        bench.install().await.ok();
        bench.fake.state().firmware.active = 0;
        let error = bench.client().restart(|_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("does not say"), "{error}");
        assert_eq!(bench.sent(), INSTALLING);
    }
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.fake.state().firmware.active = 3;
    assert!(client.restart(|_| {}).await.is_err());
    assert_eq!(bench.sent().len(), 1);
}

/// Both partitions use the same settings, and what is saved is what they are compared with.
#[tokio::test]
async fn settings_that_may_have_got_lost_are_not_saved() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    // Before the start, it has to be possible.
    client.save_to_flash(false).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench
        .fake
        .state()
        .set("/system/settings", "", "systemContact", json!("factory"));
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!found.is_good());
    let saves = bench.fake.state().saves;
    let error = client.save_to_flash(true).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareUnverified { .. }), "{error}");
    assert!(error.to_string().contains("-s switch"), "{error}");
    assert_eq!(bench.fake.state().saves, saves);
    assert!(!client.verify_firmware(None, &[]).await.unwrap().is_good());
    // Not even if it is not certain that it started.
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.change_memory(|memory| make_older(memory, 7200));
    bench
        .fake
        .state()
        .set("/system/settings", "", "systemContact", json!("factory"));
    let error = client.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareUnverified { .. }), "{error}");
    // Somebody insists, or looked.
    client.save_unverified_to_flash(false).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(found.is_good(), "{:?}", found.problems);
    client.save_to_flash(false).await.unwrap();
}

/// Only what is in the flash is there after the next start.
#[tokio::test]
async fn settings_that_are_not_saved_are_not_good() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    let change = Change::parse("system", &["systemContact=x"]).unwrap();
    let plan = client.plan(&change, Consent::default()).await.unwrap();
    client.apply(&plan, pending(), |_| {}).await.unwrap();
    let saved = client.snapshot().await.unwrap();
    let found = client.verify_firmware(Some(&saved), &[]).await.unwrap();
    assert!(
        found.problems[0].contains("not saved to flash"),
        "{:?}",
        found.problems
    );
    client.save_to_flash(false).await.unwrap();
    let found = client.verify_firmware(Some(&saved), &[]).await.unwrap();
    assert!(found.is_good(), "{:?}", found.problems);
    bench
        .store()
        .update(|memory| memory.save_in_doubt = Some(now()))
        .unwrap();
    let found = client.verify_firmware(Some(&saved), &[]).await.unwrap();
    assert!(!found.is_good());
}

/// The switch does not hold the file for longer, and somebody else's may be there then.
#[tokio::test]
async fn nothing_that_takes_long_comes_between_the_last_look_and_the_write() {
    // Something that is asked, or a terminal that does not take any more text.
    for slow in [Some("/system/firmware"), Some("/system/status"), None] {
        let bench = Bench::new().await;
        {
            let mut state = bench.fake.state();
            state.firmware.hold = Duration::from_millis(1200);
            state.firmware.slow_look = slow.map(|path| (path, Duration::from_millis(1600)));
        }
        let installed = bench
            .with_timing(|timing| timing.hold_limit = Duration::from_millis(900))
            .install(
                &bench.file(),
                &bench.options,
                |_| Ok(()),
                pending(),
                |said| {
                    if slow.is_none() && said.contains("WRITING") {
                        std::thread::sleep(Duration::from_millis(1600));
                    }
                },
            )
            .await;
        bench.unharmed();
        // Nothing is asked after the partitions.
        let is_slow = bench.fake.state().firmware.is_slow || slow.is_none();
        assert_eq!(is_slow, slow != Some("/system/status"));
        if is_slow {
            let error = installed.unwrap_err();
            assert!(error.to_string().contains("too long"), "{error}");
            not_written(&bench);
        } else {
            installed.unwrap();
        }
    }
}

/// Also after it was said that it cannot be stopped from then on.
#[tokio::test]
async fn installations_can_be_stopped_while_the_last_looks_take_long() {
    for slow in ["/system/firmware", "/system/status"] {
        let bench = Bench::new().await;
        bench.fake.state().firmware.slow_look = Some((slow, Duration::from_millis(400)));
        let stop = async {
            while !bench.fake.state().firmware.is_slow {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let installed = bench.install_until(stop, |_| {}).await;
        if bench.fake.state().firmware.is_slow {
            let error = installed.unwrap_err();
            assert!(error.to_string().contains("told to stop"), "{error}");
            not_written(&bench);
        }
    }
    let bench = Bench::new().await;
    let (tell, told) = tokio::sync::oneshot::channel();
    let mut tell = Some(tell);
    let stop = async move {
        told.await.ok();
    };
    let error = bench
        .install_until(stop, |said| {
            if said.contains("WRITING")
                && let Some(tell) = tell.take()
            {
                tell.send(()).unwrap();
            }
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("told to stop"), "{error}");
    not_written(&bench);
}

/// Whatever else is allowed.
#[tokio::test]
async fn other_models_are_not_written() {
    let bench = Bench::new().await;
    bench.fake.state().model = "TPE-3102WS".to_owned();
    let error = bench.install().await.unwrap_err();
    assert!(matches!(error, Error::WrongModel { .. }), "{error}");
    let error = bench
        .client()
        .accept_any_model()
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    assert!(problems(&error)[0].contains("TPE-3102WS"), "{error}");
    assert!(untouched(&bench.fake.state()));
}

#[tokio::test]
async fn without_a_memory_nothing_is_written() {
    let bench = Bench::new().await;
    let error = bench
        .fake
        .client()
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    let all = problems(&error).join("; ");
    assert!(all.contains("no memory"), "{all}");
    assert!(untouched(&bench.fake.state()));
}

/// The page suggests to write the active one, and the switch says success whatever was written. It may start the other one
/// then, and still call this one active.
#[tokio::test]
async fn a_write_by_somebody_else_ends_trust() {
    for (is_new, said) in [(false, "None"), (true, "None"), (true, "Upgrade Finish")] {
        let bench = Bench::new().await;
        if is_new {
            bench.change_memory(|memory| *memory = FirmwareMemory::default());
        }
        bench.write_elsewhere(1, "1.00.16");
        {
            let mut state = bench.fake.state();
            state.firmware.status = said.to_owned();
            state.firmware.does_not_start = Some(1);
        }
        let mut client = bench.client();
        let found = client.verify_firmware(None, &[]).await.unwrap();
        assert!(
            found.problems[0].contains("somebody else wrote"),
            "{found:?}"
        );
        assert_eq!((found.runs_from, bench.memory().verified), (None, None));
        assert_eq!(bench.memory().trusted, None);
        let error = bench.install().await.unwrap_err();
        assert!(
            problems(&error)[0].contains("somebody else wrote"),
            "{error}"
        );
        // As that says.
        client.restart(|_| {}).await.unwrap();
        {
            let state = bench.fake.state();
            assert_eq!((state.firmware.active, state.firmware.running), (1, 2));
        }
        bench.let_pass(2 * 3600);
        let found = bench.looks_good().await;
        assert_eq!(found.runs_from, None);
        let error = bench.install().await.unwrap_err();
        assert!(
            problems(&error)[0].contains("not known to start"),
            "{error}"
        );
        // One more start shows nothing, either.
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(2 * 3600);
        bench.install().await.unwrap_err();
        bench.unharmed();
    }
    // Also if it is seen by a restart only.
    let bench = Bench::new().await;
    bench.write_elsewhere(1, "1.00.16");
    bench.fake.state().firmware.does_not_start = Some(1);
    bench.client().restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap_err();
    bench.unharmed();
    // That an upload was checked is no write. Nor is what this tool wrote itself.
    let bench = Bench::new().await;
    bench.fake.state().firmware.status = "Firmware Check Fail".to_owned();
    bench.client().restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap();
    bench.client().restart(|_| {}).await.unwrap();
    assert_eq!(bench.memory().foreign, None);
    assert!(bench.memory().trusted.is_some());
}

/// The next start may be from the partition that it was about.
#[tokio::test]
async fn a_write_by_somebody_else_that_failed_comes_before_any_restart() {
    for again in [false, true] {
        let bench = Bench::new().await;
        {
            let mut state = bench.fake.state();
            state.firmware.status = "Image Write Fail".to_owned();
            state.firmware.does_not_start = Some(1);
        }
        let mut client = bench.client();
        let error = client.restart(|_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("did not end well"), "{error}");
        let found = client.verify_firmware(None, &[]).await.unwrap();
        assert!(found.problems[0].contains("Do not restart"), "{found:?}");
        assert_eq!(found.status.obstacles().len(), 1);
        bench.install().await.unwrap_err();
        // Other things go on.
        client.save_to_flash(false).await.unwrap();
        // Also once nothing is said any more.
        bench.fake.state().firmware.status = "None".to_owned();
        client.restart(|_| {}).await.unwrap_err();
        // Either it is written again, or somebody knows which one it is.
        if again {
            bench.write_elsewhere(1, "1.00.16");
            bench.fake.state().firmware.does_not_start = None;
        } else {
            client.activate(PartitionId::Two, |_| {}).await.unwrap();
        }
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(2 * 3600);
        bench.install().await.unwrap_err();
        bench.looks_good().await;
        bench.unharmed();
    }
}

/// The plug was pulled, and nobody looked for days.
#[tokio::test]
async fn a_start_after_a_write_by_somebody_else_can_be_told() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fake.state().firmware.status = "Image Write Fail".to_owned();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(!error.to_string().contains("firmware trust"), "{error}");
    bench.pull_plug_for(3 * UP);
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(error.to_string().contains("`firmware trust 1 "), "{error}");
    client.trust(PartitionId::One).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap();
    bench.unharmed();
}

/// A version that was only in the partition that started is the proof that it does.
#[tokio::test]
async fn trust_comes_back_with_a_start_that_shows_itself() {
    let bench = Bench::new().await;
    bench.write_elsewhere(2, "1.00.17");
    let mut client = bench.client();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(4 * 86400);
    let found = bench.looks_good().await;
    assert_eq!(found.runs_from, Some(PartitionId::One));
    assert_eq!(bench.memory().foreign, None);
    let installed = bench.install().await.unwrap();
    assert_eq!(installed.partition, PartitionId::Two);
    bench.unharmed();
}

/// Trust in one that has another version now says nothing about the one that is active.
#[tokio::test]
async fn old_trust_does_not_make_new_trust() {
    // Somebody else installed the new version in one that does not start, and then in the other one.
    let bench = Bench::new().await;
    {
        let mut state = bench.fake.state();
        state.firmware.put(2, Shown::version("1.00.17"));
        state.firmware.active = 2;
        state.firmware.does_not_start = Some(2);
        state.power_cycle();
        state.firmware.put(1, Shown::version("1.00.17"));
        state.power_cycle();
        assert_eq!(state.firmware.running, 1);
    }
    bench.let_pass(2 * 3600);
    bench.client().restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install_newer().await.unwrap_err();
    bench.unharmed();
    // The same with this tool, if nobody saw that the new version started.
    let mut bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(600);
    bench.pull_plug();
    bench.looks_good().await;
    bench.let_pass(4 * 86400);
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(4 * 86400);
    bench.options.allowed.same = true;
    bench.install().await.unwrap();
    assert_eq!(bench.memory().trusted.unwrap().partition, PartitionId::Two);
    bench.unharmed();
    bench.fake.state().firmware.does_not_start = Some(1);
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.running, 2);
    bench.let_pass(2 * 3600);
    bench.install_newer().await.unwrap_err();
    bench.unharmed();
}

/// What was active when this tool was first used need not have started.
#[tokio::test]
async fn a_choice_before_any_start_makes_no_trust() {
    let bench = Bench::new().await;
    bench.change_memory(|memory| *memory = FirmwareMemory::default());
    {
        let mut state = bench.fake.state();
        state.firmware.active = 2;
        state.firmware.does_not_start = Some(2);
    }
    let mut client = bench.client();
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let error = bench.install().await.unwrap_err();
    // It does not send anybody to the other one.
    let text = problems(&error).join("; ");
    assert!(text.contains("`firmware trust 1 "), "{text}");
    assert!(!text.contains("firmware activate"), "{text}");
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap_err();
    bench.unharmed();
}

/// However long ago it is then, and however little after the one that this tool made.
#[tokio::test]
async fn another_start_stays_another_one() {
    for (between, chosen) in [(0, false), (600, false), (180, true), (3000, true)] {
        let bench = Bench::new().await;
        bench.client().restart(|_| {}).await.unwrap();
        // It takes some time before it answers.
        bench.let_pass(82 + between);
        {
            let mut state = bench.fake.state();
            if chosen {
                state.firmware.active = 2;
            } else {
                state.firmware.does_not_start = Some(1);
            }
            state.power_cycle();
            assert_eq!(state.firmware.running, 2);
            state.firmware.active = 1;
        }
        for days in [1, 29, 70, 260] {
            bench.let_pass(days * 86400);
            let error = bench.install().await.unwrap_err();
            let text = problems(&error).join("; ");
            assert!(text.contains("did not make the last start"), "{text}");
        }
        bench.unharmed();
    }
    // Nobody looked for long, so that the clocks may be apart.
    let bench = Bench::new().await;
    bench.let_pass(400 * 86400);
    bench.fake.state().let_pass(300);
    bench.install().await.unwrap_err();
    bench.client().restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap();
    bench.unharmed();
}

/// What is remembered is about the switch, whatever it is called, and whatever becomes of what is remembered otherwise.
#[tokio::test]
async fn another_name_does_not_make_anything_forgotten() {
    let key = "switch2";
    // A partition that was not written well is not started.
    let bench = Bench::new().await;
    {
        let mut state = bench.fake.state();
        state.firmware.ends = Ends::FinishesAs("Image Write Fail");
        state.firmware.moves_active = true;
    }
    bench.install().await.unwrap_err();
    for mut client in [bench.client(), bench.client_called(key)] {
        let error = client.restart(|_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("did not end well"), "{error}");
        let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("did not end well"), "{error}");
    }
    // One that is not known to start is not trusted.
    let bench = Bench::new().await;
    bench.fake.state().firmware.does_not_start = Some(2);
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap_err();
    let mut other = bench.client_called(key);
    other.save_unverified_to_flash(false).await.unwrap();
    other.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let file = bench.file();
    other
        .install(&file, &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    bench.unharmed();
    // An open write is one, also after a crash of this computer that damaged the other file, and what was done about it.
    let bench = Bench::new().await;
    bench.install_without_an_end().await;
    std::fs::write(bench.store().path(), "").unwrap();
    let ports = [PortId::Physical(1)].into();
    let error = bench.client().clear_counters(&ports).await.unwrap_err();
    assert!(matches!(error, Error::Damaged { .. }), "{error}");
    bench.client().forget_mac().unwrap();
    for mut client in [bench.client(), bench.client_called(key)] {
        let error = client.clear_counters(&ports).await.unwrap_err();
        assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    }
    assert!(bench.memory().writing.is_some());
}

/// It may have had an open write in it.
#[tokio::test]
async fn a_firmware_memory_that_is_damaged_stops_everything_until_somebody_says_what_starts() {
    let bench = Bench::new().await;
    let path = bench.store().firmware_path(SWITCH_MAC.parse().unwrap());
    std::fs::write(&path, "").unwrap();
    let mut client = bench.client();
    let change = Change::parse("system", &["systemContact=x"]).unwrap();
    let plan = client.plan(&change, Consent::default()).await.unwrap();
    for error in [
        client.restart(|_| {}).await.map(drop),
        client.save_to_flash(false).await.map(drop),
        client.apply(&plan, pending(), |_| {}).await.map(drop),
        client.activate(PartitionId::Two, |_| {}).await.map(drop),
        client.ping("192.0.2.1").await.map(drop),
        bench.install().await.map(drop),
        client
            .forget_mac()
            .and(bench.client().restart(|_| {}).await.map(drop)),
    ] {
        let error = error.unwrap_err();
        assert!(matches!(error, Error::FirmwareDamaged { .. }), "{error}");
        assert!(error.to_string().contains("firmware trust"), "{error}");
    }
    assert!(untouched(&bench.fake.state()));
    client.system().await.unwrap();
    bench.fake.state().firmware.status = "Image Writing".to_owned();
    client.trust(PartitionId::One).await.unwrap_err();
    bench.fake.state().firmware.status = "None".to_owned();
    client.trust(PartitionId::One).await.unwrap();
    client.save_to_flash(false).await.unwrap();
    bench.install().await.unwrap_err();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap();
    bench.unharmed();
}

/// There has to be a way on after the worst that is survived, also if nothing shows the start.
#[tokio::test]
async fn a_switch_that_started_after_all_can_be_restarted() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.writes_both = true;
    bench.install().await.unwrap_err();
    let mut client = bench.client();
    // Not before it did.
    let error = client.trust(PartitionId::One).await.unwrap_err();
    assert!(problems(&error)[0].contains("did not restart"), "{error}");
    let why = client.why_not_restart().await.unwrap().unwrap();
    assert!(!why.contains("firmware trust"), "{why}");
    bench.fake.state().firmware.writes_both = false;
    // Somebody wrote both with the web page, and pulled the plug. Nobody looked for days.
    for partition in [1, 2] {
        bench.write_elsewhere(partition, "1.00.17");
    }
    bench.let_pass(3600);
    bench.pull_plug_for(3 * UP);
    let why = client.why_not_restart().await.unwrap().unwrap();
    assert!(
        why.contains("`firmware trust 1 --yes --i-know -s switch`"),
        "{why}"
    );
    client.restart(|_| {}).await.unwrap_err();
    client.trust(PartitionId::One).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.looks_good().await;
    client.save_to_flash(false).await.unwrap();
    let installed = bench.install_newer().await.unwrap();
    assert_eq!(installed.partition, PartitionId::Two);
    // A power cut that is noticed counts as a start.
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.let_pass(3600);
    bench.pull_plug();
    bench.looks_good().await;
    client.save_to_flash(false).await.unwrap();
}

/// The only proof that there is, if it speaks against one.
#[tokio::test]
async fn a_partition_that_did_not_start_is_remembered() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    bench.fake.state().firmware.does_not_start = Some(2);
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    // Not once more.
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("did not start"), "{error}");
    assert!(
        problems(&error)[0].contains("firmware activate 1"),
        "{error}"
    );
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let found = bench.looks_good().await;
    assert_eq!(
        (found.runs_from, found.way_back),
        (Some(PartitionId::One), None)
    );
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("did not start"), "{error}");
    // It can be written again at once, as it is no way back, and that is something else.
    bench.install().await.unwrap();
    bench.fake.state().firmware.does_not_start = None;
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = bench.looks_good().await;
    assert_eq!(found.runs_from, Some(PartitionId::Two));
    bench.unharmed();
}

/// The one that ran instead is known to start, whatever came of its last write, and whatever somebody else does later.
#[tokio::test]
async fn the_partition_that_started_instead_can_be_chosen() {
    for written_later in [false, true] {
        let bench = Bench::new().await;
        let mut client = bench.client();
        bench.fake.state().firmware.ends = Ends::Restarts;
        bench.install().await.unwrap_err();
        // It was nearly over.
        let written = Shown::version("1.00.17");
        bench.fake.state().firmware.put(2, written);
        bench.let_pass(3600);
        let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("did not end well"), "{error}");
        bench.write_elsewhere(1, "1.00.18");
        bench.fake.state().firmware.does_not_start = Some(1);
        client.restart(|_| {}).await.unwrap();
        assert_eq!(bench.fake.state().firmware.running, 2);
        if written_later {
            bench.write_elsewhere(2, "1.00.17");
        }
        // As this says.
        let error = client.restart(|_| {}).await.unwrap_err();
        let command = "`firmware activate 2 --yes --i-know -s switch`";
        assert!(problems(&error)[0].contains(command), "{error}");
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(3600);
        let found = bench.looks_good().await;
        assert_eq!(
            (found.runs_from, found.way_back),
            (Some(PartitionId::Two), None)
        );
        bench.unharmed();
    }
}

/// A run can stand still for longer than the switch was up, as with a computer that sleeps.
#[tokio::test]
async fn a_start_during_a_long_pause_is_noticed() {
    for before_check in [false, true] {
        let bench = Bench::new().await;
        // Restarted by this tool some time ago.
        bench.client().restart(|_| {}).await.unwrap();
        bench.let_pass(4000);
        let pause = || {
            {
                let mut state = bench.fake.state();
                state.firmware.does_not_start = Some(1);
                state.power_cycle();
            }
            bench.let_pass(5000);
        };
        let error = bench
            .client()
            .install(
                &bench.file(),
                &bench.options,
                |_| {
                    if !before_check {
                        pause();
                    }
                    Ok(())
                },
                pending(),
                |said| {
                    if before_check && said.contains("check the file") {
                        pause();
                    }
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::FirmwareNotWritten { .. }), "{error}");
        let uploads = bench.fake.state().firmware.uploads.len();
        assert_eq!(uploads, usize::from(before_check));
        bench.unharmed();
        assert_eq!(bench.memory().writing, None);
    }
}

/// An upload deletes what a write reads, and the partition that is written then has nothing.
#[tokio::test]
async fn nothing_is_uploaded_while_somebody_else_writes() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.write_time = Duration::from_secs(60);
    let begin = |_: &_| {
        bench.begin_elsewhere(1);
        // It is not held any more, so nothing is said about uploads.
        bench.fake.state().firmware.hold = Duration::ZERO;
        Ok(())
    };
    let error = bench
        .client()
        .install(&bench.file(), &bench.options, begin, pending(), |_| {})
        .await
        .unwrap_err();
    let Error::FirmwareNotWritten { left, .. } = &error else {
        panic!("{error}");
    };
    assert!(left.contains("SOMEBODY ELSE IS WRITING"), "{left}");
    assert!(left.contains("Do not restart"), "{left}");
    // Nothing is cancelled, either.
    assert_eq!(bench.sent(), INSTALLING[..1]);
    bench.unharmed();
    bench.fake.state().firmware.write_time = Duration::ZERO;
    bench.until_not_writing().await;
    let shown = bench.fake.state().firmware.shown[0].clone();
    assert_eq!(shown.version, "IMG-1.00.17");
    // While it is uploading something, or holds it.
    let bench = Bench::new().await;
    let upload = |_: &_| {
        bench.fake.state().firmware.uploading = Some(5);
        Ok(())
    };
    let error = bench
        .client()
        .install(&bench.file(), &bench.options, upload, pending(), |_| {})
        .await
        .unwrap_err();
    assert!(error.to_string().contains("is being uploaded"), "{error}");
    assert_eq!(bench.sent(), INSTALLING[..1]);
    // After the upload, it is still not told anything.
    let bench = Bench::new().await;
    bench.fake.state().firmware.write_time = Duration::from_secs(60);
    let error = bench
        .install_until(pending(), |said| {
            if said.contains("check the file") {
                bench.begin_elsewhere(1);
            }
        })
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("SOMEBODY ELSE IS WRITING"),
        "{error}"
    );
    assert!(!bench.sent().iter().any(|line| line.contains("cancel")));
}

/// Before that, all was good with another choice.
#[tokio::test]
async fn a_look_that_began_before_a_choice_does_not_count() {
    let bench = Bench::new().await;
    bench.install().await.unwrap();
    bench.client().restart(|_| {}).await.unwrap();
    let (mut verifier, mut activator) = (bench.client(), bench.client());
    let (found, activated) = tokio::join!(
        verifier.verify_firmware(None, &[]),
        activator.activate(PartitionId::Two, |_| {})
    );
    activated.unwrap();
    let found = found.unwrap();
    assert!(!found.is_good());
    assert!(found.problems[0].contains("while this looked"), "{found:?}");
    assert_eq!(bench.memory().verified, None);
    let mut client = bench.client();
    client.restart(|_| {}).await.unwrap();
    bench
        .fake
        .state()
        .set("/system/settings", "", "systemContact", json!("lost"));
    let error = client.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareUnverified { .. }), "{error}");
}

/// With the web page, or another computer.
#[tokio::test]
async fn the_end_of_a_write_by_somebody_else_is_waited_for() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.write_time = Duration::from_secs(60);
    bench.begin_elsewhere(2);
    let mut client = bench.client();
    let error = client.watch_write(ready(()), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    let mut said = Vec::new();
    let seen = client
        .watch_write(pending(), |text| {
            said.push(text.to_owned());
            bench.fake.state().firmware.write_time = Duration::ZERO;
        })
        .await
        .unwrap();
    assert!(
        matches!(&seen, Watched::OthersEnded { said } if said == "None, finished"),
        "{seen:?}"
    );
    assert!(said[0].contains("is writing firmware"), "{said:?}");
    assert!(!bench.fake.state().firmware.is_writing());
    // What it was is not known.
    assert!(bench.memory().foreign.is_some() && bench.memory().trusted.is_none());
    let seen = client.watch_write(pending(), |_| {}).await.unwrap();
    assert!(matches!(seen, Watched::Nothing { .. }));
    // It does not say so for a moment, between two parts of it.
    let bench = Bench::new().await;
    {
        let mut state = bench.fake.state();
        state.firmware.finish = true;
        let says = ["Image Erasing", "None", "None", "Image Writing", "None"];
        state.firmware.says_first = says.map(str::to_owned).into();
    }
    let seen = bench.client().watch_write(pending(), |_| {}).await.unwrap();
    assert!(
        matches!(&seen, Watched::OthersEnded { said } if said == "None, finished"),
        "{seen:?}"
    );
    // A switch that does not answer for a while may be at it.
    let bench = Bench::new().await;
    bench.fake.state().firmware.status = "Image Writing".to_owned();
    let mut client = bench.with_timing(|timing| timing.write_limit = Duration::from_millis(300));
    let silent = tokio::sync::Notify::new();
    let watch = client.watch_write(pending(), |said| {
        if said.contains("Image Writing") {
            bench.fake.state().failing_reads = u32::MAX;
            silent.notify_one();
        }
    });
    let silence = async {
        silent.notified().await;
        tokio::time::sleep(Duration::from_millis(900)).await;
        let mut state = bench.fake.state();
        state.failing_reads = 0;
        state.firmware.status = "None".to_owned();
    };
    let (seen, ()) = tokio::join!(watch, silence);
    assert!(matches!(seen.unwrap(), Watched::OthersEnded { .. }));
}

/// What is left of an upload may never go away, and neither does what a switch says that has other words.
#[tokio::test]
async fn what_the_switch_says_for_ever_means_nothing() {
    for said in ["Firmware Check", "Downloading", "Idle", ""] {
        let bench = Bench::new().await;
        bench.fake.state().firmware.status = said.to_owned();
        let mut client = bench.client();
        for error in [
            client.restart(|_| {}).await.map(drop),
            client.save_to_flash(false).await.map(drop),
            client.activate(PartitionId::Two, |_| {}).await.map(drop),
        ] {
            let error = error.unwrap_err();
            let told = match &error {
                Error::FirmwareBusy { .. } => {
                    error.to_string().contains("`firmware watch -s switch`")
                }
                other => problems(other)[0].contains("is writing firmware"),
            };
            assert!(told, "{error}");
        }
        assert!(untouched(&bench.fake.state()));
        let mut watcher = bench.with_timing(|timing| {
            timing.write_limit = Duration::from_millis(300);
        });
        let seen = watcher.watch_write(pending(), |_| {}).await.unwrap();
        assert!(matches!(seen, Watched::LeftOver { .. }), "{seen:?}");
        // At once from then on.
        let seen = client.watch_write(pending(), |_| {}).await.unwrap();
        assert!(matches!(seen, Watched::LeftOver { .. }), "{seen:?}");
        client.save_to_flash(false).await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        // But not for something else that it says, or after that.
        bench.fake.state().firmware.status = "Image Writing".to_owned();
        client.restart(|_| {}).await.unwrap_err();
        bench.fake.state().firmware.status = said.to_owned();
        client.restart(|_| {}).await.unwrap_err();
        watcher.watch_write(pending(), |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.unharmed();
        // A restart ends that as well.
        bench.let_pass(600);
        bench.fake.state().firmware.status = said.to_owned();
        client.restart(|_| {}).await.unwrap_err();
    }
    // One that fails to answer the question, as new firmware may.
    let bench = Bench::new().await;
    bench.fake.state().firmware.upgrade_status_fails = Some(500);
    let mut client = bench.with_timing(|timing| timing.write_limit = Duration::from_millis(500));
    client.restart(|_| {}).await.unwrap_err();
    let seen = client.watch_write(pending(), |_| {}).await.unwrap();
    assert!(matches!(seen, Watched::LeftOver { .. }), "{seen:?}");
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
}

/// What the switch has after an upload that was only tried has to be told.
#[tokio::test]
async fn a_trial_that_leaves_something_is_a_failure() {
    let mut bench = Bench::new().await;
    bench.options.upload_only = true;
    bench.fake.state().firmware.keeps_files = true;
    let error = bench.install().await.unwrap_err();
    let Error::FirmwareNotWritten { left, .. } = &error else {
        panic!("{error}");
    };
    assert!(left.contains("MAY STILL HAVE THE FILE"), "{left}");
    // The way on that it names is one.
    let bench = Bench::new().await;
    let error = bench
        .install_until(pending(), |said| {
            if said.contains("having the switch check") {
                bench.fake.state().firmware.status = "Firmware Check".to_owned();
            }
        })
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("`firmware watch -s switch`"),
        "{error}"
    );
    assert!(
        bench
            .sent()
            .last()
            .unwrap()
            .contains("cancel_upgrade_prepare")
    );
    let mut client = bench.with_timing(|timing| timing.write_limit = Duration::from_millis(300));
    client.restart(|_| {}).await.unwrap_err();
    client.watch_write(pending(), |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap();
    bench.unharmed();
}

/// Somebody looks again, and did not see what was said before.
#[tokio::test]
async fn nothing_advises_what_may_be_the_end() {
    type Knob = fn(&mut State);
    let knobs: [(&str, Knob); 3] = [
        ("neither", |s| s.firmware.writes_both = true),
        ("does not say which partition", |s| s.firmware.active = 0),
        ("did not end well", |s| {
            s.firmware.ends = Ends::FinishesAs("Image Write Fail");
            s.firmware.moves_active = true;
        }),
    ];
    for (index, (text, knob)) in knobs.into_iter().enumerate() {
        let bench = Bench::new().await;
        if index != 1 {
            knob(&mut bench.fake.state());
        }
        bench.install().await.ok();
        if index == 1 {
            knob(&mut bench.fake.state());
        }
        let mut client = bench.client();
        let refusal = client.restart(|_| {}).await.unwrap_err();
        assert!(problems(&refusal)[0].contains(text), "{refusal}");
        let found = client.verify_firmware(None, &[]).await.unwrap();
        assert!(!found.is_good());
        let plan = client
            .plan_install(&bench.file(), &bench.options)
            .await
            .unwrap();
        let facts = client.facts(&[]).await.unwrap();
        let findings = health::judge(&facts);
        let told = findings
            .iter()
            .filter(|finding| finding.area == "firmware")
            .filter(|finding| finding.severity != health::Severity::Good)
            .map(|finding| (finding.severity, finding.text.clone()));
        let [(severity, finding)] = &told.collect::<Vec<_>>()[..] else {
            panic!("{findings:?}");
        };
        assert_eq!(*severity, health::Severity::Problem);
        assert!(finding.contains(text), "{finding}");
        let obstacles = found.status.obstacles();
        assert_eq!(obstacles.len(), 1, "{obstacles:?}");
        for said in [
            obstacles[0].text.clone(),
            found.problems.join("; "),
            plan.problems
                .iter()
                .map(ToString::to_string)
                .collect::<String>(),
            finding.clone(),
            client.why_not_restart().await.unwrap().unwrap(),
        ] {
            assert!(said.contains(text), "{said}");
            for advice in [
                "`restart --yes",
                "Restart it first",
                "Restart the switch first",
            ] {
                assert!(!said.contains(advice), "{said}");
            }
        }
        // Where there is a way back, it is one that works.
        assert_eq!(found.way_back.is_some(), index == 2, "{found:?}");
        if let Some(way_back) = found.way_back {
            client.activate(way_back, |_| {}).await.unwrap();
            client.restart(|_| {}).await.unwrap();
        }
    }
}

/// New firmware may answer otherwise than the one that the tool was written for, and has to be left then.
#[tokio::test]
async fn the_way_back_is_one() {
    type Knob = fn(&mut State);
    let knobs: [Knob; 5] = [
        |s| {
            s.firmware.upgrade_status_fails = Some(404);
            s.firmware.does_not_tell = true;
        },
        |s| s.firmware.does_not_tell = true,
        |s| {
            s.odd_names
                .insert("/system/firmware/upgrade_status".to_owned());
        },
        // What is asked about uploads is of no interest for that, nor is the kind of flash.
        |s| {
            s.odd_names.insert("/system/boardinfo".to_owned());
        },
        |_| {},
    ];
    for (index, knob) in knobs.into_iter().enumerate() {
        let bench = Bench::new().await;
        let mut client = bench.client();
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        knob(&mut bench.fake.state());
        let found = client.verify_firmware(None, &[]).await.unwrap();
        assert_eq!(found.is_good(), index == 4, "{:?}", found.problems);
        // It may be writing, until it was found out that it is not.
        if index < 3 {
            assert!(
                found.problems[0].contains("`firmware watch -s switch`"),
                "{:?}",
                found.problems
            );
            client.activate(PartitionId::One, |_| {}).await.unwrap_err();
            bench
                .with_timing(|timing| timing.write_limit = Duration::from_millis(300))
                .watch_write(pending(), |_| {})
                .await
                .unwrap();
            let found = bench.looks_good().await;
            assert_eq!(found.way_back, Some(PartitionId::One), "{index}");
        }
        client.save_to_flash(false).await.unwrap();
        // Nothing more is installed by it.
        bench.let_pass(4 * 86400);
        assert_eq!(bench.install_newer().await.is_err(), index < 4);
        if index == 4 {
            continue;
        }
        client.activate(PartitionId::One, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        assert_eq!(bench.fake.state().firmware.version, "v1.00.16");
        bench.unharmed();
    }
    // If there is none, all is not good.
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.fake.state().firmware.upgrade_status_fails = Some(500);
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!found.is_good());
    assert_eq!((found.way_back, bench.memory().verified), (None, None));
}

/// The only thing that is known to crash the switch.
#[tokio::test]
async fn a_cable_test_is_a_restart() {
    let bench = Bench::new().await;
    bench.fake.state().cable_test_crashes = true;
    let mut client = bench.client();
    let port = PortId::Physical(3);
    bench.fake.state().firmware.status = "Image Writing".to_owned();
    let error = client.cable_test(port, false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    assert!(untouched(&bench.fake.state()));
    bench.fake.state().firmware.status = "None".to_owned();
    let error = client.cable_test(port, false).await.unwrap_err();
    assert!(matches!(error, Error::Restarted { .. }), "{error}");
    let bench = Bench::new().await;
    bench.fake.state().firmware.writes_both = true;
    bench.install().await.unwrap_err();
    bench.fake.state().cable_test_crashes = true;
    let error = bench.client().cable_test(port, false).await.unwrap_err();
    assert!(problems(&error)[0].contains("neither"), "{error}");
    assert_eq!(bench.sent(), INSTALLING);
}

/// What the switch says is about the start since when it is up, whether that start shows or not.
#[tokio::test]
async fn what_somebody_else_wrote_after_a_power_cut_is_noticed() {
    for up in [0, 3 * UP] {
        let mut bench = Bench::new().await;
        bench.options.allowed.same = true;
        let same = inspect(&Firmware::version("1.00.16"));
        let mut client = bench.client();
        client
            .install(&same, &bench.options, |_| Ok(()), pending(), |_| {})
            .await
            .unwrap();
        bench.let_pass(3600);
        bench.pull_plug_for(up);
        client.firmware_status().await.unwrap();
        bench.write_elsewhere(1, "1.00.16");
        bench.fake.state().firmware.does_not_start = Some(1);
        client.restart(|_| {}).await.unwrap();
        assert_eq!(bench.fake.state().firmware.running, 2);
        bench.let_pass(4 * 86400);
        let found = bench.looks_good().await;
        assert_eq!((found.runs_from, found.way_back), (None, None), "{up}");
        bench.options.allowed.same = false;
        bench.install_newer().await.unwrap_err();
        bench.unharmed();
    }
}

/// It cannot be left of a write that this tool saw to end well, nor of one before the start.
#[tokio::test]
async fn a_failure_after_an_own_write_is_somebody_elses() {
    for cut in [None, Some(0), Some(3 * UP)] {
        let bench = Bench::new().await;
        bench.install().await.unwrap();
        bench.let_pass(3600);
        if let Some(up) = cut {
            bench.pull_plug_for(up);
        }
        bench.fake.state().firmware.status = "Image Write Fail".to_owned();
        let error = bench.client().restart(|_| {}).await.unwrap_err();
        assert!(
            problems(&error)[0].contains("somebody else"),
            "{cut:?}: {error}"
        );
    }
    // But of one that failed. A file that is looked at, or was not taken, is no write.
    for (ends, said) in [
        (Ends::FinishesAs("Image Write Fail"), None),
        (Ends::Finishes, Some("Firmware Check")),
        (Ends::Finishes, Some("Firmware Check Fail")),
    ] {
        let bench = Bench::new().await;
        bench.fake.state().firmware.ends = ends;
        bench.install().await.ok();
        if let Some(said) = said {
            bench.fake.state().firmware.status = said.to_owned();
        }
        bench.client().firmware_status().await.unwrap();
        assert_eq!(bench.memory().foreign, None, "{said:?}");
    }
    // Nor does it say anything about what somebody else wrote.
    let bench = Bench::new().await;
    bench.fail_elsewhere(2, "1.00.17");
    let mut client = bench.client();
    client.restart(|_| {}).await.unwrap_err();
    bench.fake.state().firmware.status = "Firmware Check Fail".to_owned();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("Image Write Fail"), "{error}");
}

/// The switch was up for longer when it was made than when the write failed.
#[tokio::test]
async fn a_choice_before_the_last_start_is_none_after_a_write_that_failed() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.let_pass(3600);
    bench.pull_plug_for(3600);
    client.firmware_status().await.unwrap();
    bench.fail_elsewhere(2, "1.00.17");
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("somebody else"), "{error}");
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.let_pass(3600);
    // Nobody looked, so that the choice may be from this start.
    bench.pull_plug_for(UP / 2);
    bench.fail_elsewhere(2, "1.00.17");
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("somebody else"), "{error}");
}

/// Also after a start that nobody saw, and whether something has to be sent for it or not.
#[tokio::test]
async fn a_choice_after_a_write_that_failed_counts() {
    let (one, two) = (PartitionId::One, PartitionId::Two);
    for (bad, good, again) in [
        (2, one, false),
        (1, two, false),
        (2, one, true),
        (1, two, true),
    ] {
        let bench = Bench::new().await;
        let mut client = bench.client();
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(3600);
        bench.fail_elsewhere(bad, "1.00.17");
        client.firmware_status().await.unwrap();
        bench.pull_plug_for(2 * 3600);
        let error = client.restart(|_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("firmware activate"), "{error}");
        let done = client.activate(good, |_| {}).await.unwrap();
        assert_eq!(done.sent, good == two);
        // It does not count for one that failed since.
        if again {
            bench.fake.state().firmware.status = "Image Write Error".to_owned();
            let error = client.restart(|_| {}).await.unwrap_err();
            assert!(problems(&error)[0].contains("Write Error"), "{error}");
            client.activate(good, |_| {}).await.unwrap();
        }
        client.restart(|_| {}).await.unwrap();
        assert_eq!(bench.fake.state().firmware.running, 3 - bad);
        bench.unharmed();
    }
    // Nor does one that the switch did not take.
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.fail_elsewhere(1, "1.00.17");
    client.restart(|_| {}).await.unwrap_err();
    bench.fake.state().refuses.insert(ADVANCED.to_owned(), 4309);
    client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("somebody else"), "{error}");
    bench.unharmed();
}

/// A choice takes back that something is finished.
#[tokio::test]
async fn what_is_finished_after_a_choice_is_somebody_elses() {
    // The same version as before, which does not start.
    let mut bench = Bench::new().await;
    bench.options.allowed.same = true;
    let same = inspect(&Firmware::version("1.00.16"));
    let mut client = bench.client();
    client
        .install(&same, &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap();
    for partition in [PartitionId::Two, PartitionId::One] {
        client.activate(partition, |_| {}).await.unwrap();
    }
    client.firmware_status().await.unwrap();
    assert_eq!(bench.memory().foreign, None);
    bench.write_elsewhere(1, "1.00.16");
    bench.fake.state().firmware.does_not_start = Some(1);
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.running, 2);
    bench.let_pass(4 * 86400);
    let found = bench.looks_good().await;
    assert_eq!((found.runs_from, found.way_back), (None, None));
    bench.options.allowed.same = false;
    bench.install_newer().await.unwrap_err();
    bench.unharmed();
    // The old version once more, to be the way back.
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.write_elsewhere(1, "1.00.16");
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(4 * 86400);
    assert_eq!(bench.looks_good().await.way_back, None);
    // Unless it is not known that the switch took the choice.
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    let finished = bench.fake.state().firmware.status.clone();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.change_memory(|memory| memory.activated.as_mut().unwrap().seen = false);
    bench.fake.state().firmware.finish = true;
    assert_eq!(bench.fake.state().firmware.status, finished);
    client.firmware_status().await.unwrap();
    assert_eq!(bench.memory().foreign, None);
}

/// Which one it was is known once the other one started.
#[tokio::test]
async fn a_partition_that_somebody_else_did_not_write_well_is_remembered() {
    for told in [false, true] {
        let bench = Bench::new().await;
        bench.fail_elsewhere(2, "1.00.17");
        let mut client = bench.client();
        client.restart(|_| {}).await.unwrap_err();
        if told {
            bench.pull_plug_for(3 * UP);
            client.trust(PartitionId::One).await.unwrap();
        } else {
            client.activate(PartitionId::One, |_| {}).await.unwrap();
            client.restart(|_| {}).await.unwrap();
        }
        bench.let_pass(2 * 3600);
        let found = bench.looks_good().await;
        assert_eq!(found.way_back, None);
        let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
        assert!(problems(&error)[0].contains("Write it again"), "{error}");
        // Until it has something else.
        if told {
            client.restart(|_| {}).await.unwrap();
            bench.let_pass(2 * 3600);
            bench.looks_good().await;
        }
        bench.install_newer().await.unwrap();
        bench.fake.state().firmware.does_not_start = None;
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        let found = bench.looks_good().await;
        assert_eq!(found.runs_from, Some(PartitionId::Two));
        bench.unharmed();
    }
    // Both have the same version, so that it is not known, and can only be said.
    let bench = Bench::new().await;
    bench.fail_elsewhere(2, "1.00.16");
    let mut client = bench.client();
    client.restart(|_| {}).await.unwrap_err();
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.looks_good().await.way_back, None);
    let plan = client.plan_activation(PartitionId::Two).await.unwrap();
    assert!(
        plan.notes.iter().any(|note| note.contains("Write Fail")),
        "{:?}",
        plan.notes
    );
}

/// The one that is active can be the other one, so that choosing it is somebody's word.
#[tokio::test]
async fn the_partition_that_is_active_can_be_chosen_after_a_write_that_failed() {
    let bench = Bench::new().await;
    bench.fail_elsewhere(2, "1.00.16");
    let mut client = bench.client();
    client.restart(|_| {}).await.unwrap_err();
    let done = client.activate(PartitionId::One, |_| {}).await.unwrap();
    assert!(!done.sent && bench.sent().is_empty());
    let memory = bench.memory();
    assert_eq!(
        (memory.activated, memory.foreign.unwrap().chosen),
        (None, true)
    );
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.running, 1);
    // Going to and fro takes back that it is finished, which is no news.
    let bench = Bench::new().await;
    bench.fail_elsewhere(2, "1.00.16");
    client = bench.client();
    client.restart(|_| {}).await.unwrap_err();
    for partition in [PartitionId::Two, PartitionId::One] {
        client.activate(partition, |_| {}).await.unwrap();
    }
    client.restart(|_| {}).await.unwrap();
    // A file that was not taken is nothing that was written, also if something was before.
    let bench = Bench::new().await;
    bench.write_elsewhere(2, "1.00.17");
    bench.fake.state().firmware.status = "Firmware Check Fail".to_owned();
    bench.client().restart(|_| {}).await.unwrap();
}

/// What is in the partition may be the only way back.
#[tokio::test]
async fn a_write_that_was_refused_changes_nothing() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.looks_good().await;
    bench.let_pass(4 * 86400);
    let found = bench.looks_good().await;
    assert_eq!(
        (found.runs_from, found.way_back),
        (Some(PartitionId::Two), Some(PartitionId::One))
    );
    let before = bench.memory();
    bench.fake.state().firmware.written.clear();
    bench.fake.state().refuses.insert(ADVANCED.to_owned(), 4304);
    let error = bench.install_newer().await.unwrap_err();
    assert!(matches!(error, Error::FirmwareNotWritten { .. }), "{error}");
    assert!(error.to_string().contains("code 4304"), "{error}");
    bench.fake.state().refuses.clear();
    assert!(bench.fake.state().firmware.written.is_empty());
    assert_eq!(bench.memory(), before);
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, Some(PartitionId::One));
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.version, "v1.00.16");
    // Unless something is there that was not.
    let bench = Bench::new().await;
    let error = bench
        .install_until(pending(), |said| {
            if said.contains("WRITING") {
                let mut state = bench.fake.state();
                state.refuses.insert(ADVANCED.to_owned(), 4305);
                state.firmware.put(2, Shown::damaged());
            }
        })
        .await
        .unwrap_err();
    assert!(matches!(error, Error::FirmwareWrite { .. }), "{error}");
    assert!(matches!(bench.end(), WriteEnd::Failed(_)));
}

/// The clock goes back to the last save, which is before the last start as well.
#[tokio::test]
async fn a_power_cut_is_a_start() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.let_pass(3600);
    bench.pull_plug_for(0);
    let found = bench.looks_good().await;
    assert_eq!(found.status.version.as_deref(), Some("v1.00.17"));
    client.save_to_flash(false).await.unwrap();
}

/// A time server sets it, for example. The switch only went on.
#[tokio::test]
async fn a_computer_whose_clock_was_set_shows_no_restart() {
    for (passed, set) in [(0, 60), (600, -3600), (600, -60), (600, 60), (600, 3600)] {
        let bench = Bench::new().await;
        bench.change_memory(|memory| *memory = FirmwareMemory::default());
        bench.fake.state().firmware.does_not_start = Some(2);
        let mut client = bench.client();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        bench.let_pass(passed);
        bench.change_memory(|memory| {
            let when = &mut memory.activated.as_mut().unwrap().event.when;
            when.unix_time = when.unix_time.saturating_add_signed(set);
        });
        let error = client.trust(PartitionId::Two).await.unwrap_err();
        assert!(
            problems(&error)[0].contains("did not restart"),
            "{passed} {set}: {error}"
        );
    }
}

/// What was not seen to start is none, whatever the switch shows for it.
#[tokio::test]
async fn only_what_started_is_a_way_back() {
    // Before anything was installed.
    let bench = Bench::new().await;
    let mut client = bench.client();
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, None);
    // Written, and not chosen, so that the switch goes on with the old one.
    bench.install().await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench
        .fake
        .state()
        .set("/system/settings", "", "systemContact", json!("x"));
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert_eq!((found.is_good(), found.way_back), (false, None));
    assert!(
        found
            .notes
            .iter()
            .any(|note| note.contains("never seen to start")),
        "{:?}",
        found.notes
    );
    // What ran before is one, until somebody else writes something.
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, Some(PartitionId::One));
    // Both ways.
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, Some(PartitionId::Two));
    bench.write_elsewhere(2, "1.00.17");
    client.restart(|_| {}).await.unwrap();
    let found = bench.looks_good().await;
    assert_eq!(found.way_back, None);
}

/// A program behind that one question that hangs, as a restart would end.
#[tokio::test]
async fn a_question_that_is_never_answered_can_be_found_to_mean_nothing() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    bench.fake.state().firmware.upgrade_status_hangs_up = true;
    for error in [
        client.restart(|_| {}).await.map(drop),
        client.save_unverified_to_flash(false).await.map(drop),
        client.activate(PartitionId::One, |_| {}).await.map(drop),
    ] {
        let error = error.unwrap_err().to_string();
        assert!(error.contains("but not this one"), "{error}");
        assert!(error.contains("`firmware watch -s switch`"), "{error}");
    }
    let mut watcher = bench.with_timing(|timing| timing.write_limit = Duration::from_millis(300));
    let watch = watcher.watch_write(pending(), |_| {});
    let seen = tokio::time::timeout(Duration::from_secs(20), watch).await;
    let seen = seen.unwrap().unwrap();
    assert!(matches!(seen, Watched::LeftOver { .. }), "{seen:?}");
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    assert_eq!(bench.fake.state().firmware.version, "v1.00.16");
    // One that does not answer anything is something else.
    bench.fake.state().dead = true;
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(error.is_temporary(), "{error}");
    // A write of this tool is over after a restart, also then.
    let bench = Bench::new().await;
    bench.install_without_an_end().await;
    bench.let_pass(2 * 3600);
    bench.fake.state().firmware.upgrade_status_hangs_up = true;
    let status = bench.client().firmware_status().await.unwrap();
    assert!(status.memory.writing.is_some());
    bench.pull_plug();
    let status = bench.client().firmware_status().await.unwrap();
    assert_eq!(status.memory.writing, None);
}

/// Only what this tool did itself has to be on the disk before it goes on.
#[cfg(unix)]
#[tokio::test]
async fn looks_that_cannot_be_stored_stop_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let bench = Bench::new().await;
    let allow = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(bench.directory.path(), mode).unwrap();
    };
    bench.let_pass(3600);
    allow(0o500);
    let mut client = bench.client();
    let facts = client.facts(&[]).await.unwrap();
    let unread = facts.unread.len();
    let refused = client.activate(PartitionId::Two, |_| {}).await;
    let restarted = client.restart(|_| {}).await;
    allow(0o700);
    assert_eq!(unread, 1, "{:?}", facts.unread);
    assert!(matches!(refused, Err(Error::Store { .. })), "{refused:?}");
    restarted.unwrap();
    // It could not be noted.
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap_err();
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    bench.install().await.unwrap();
    bench.unharmed();
}

/// The old one goes on running, so that there is nothing to look at before settings are saved.
#[tokio::test]
async fn settings_can_be_saved_if_what_was_written_was_not_chosen() {
    for looked in [false, true] {
        let bench = Bench::new().await;
        let mut client = bench.client();
        bench.install().await.unwrap();
        bench.let_pass(20 * 86400);
        bench.pull_plug_for(if looked { 600 } else { 30 * 86400 });
        if looked {
            client.firmware_status().await.unwrap();
        }
        let change = Change::parse("system", &["systemContact=mine"]).unwrap();
        let plan = client.plan(&change, Consent::default()).await.unwrap();
        client.apply(&plan, pending(), |_| {}).await.unwrap();
        // It does not advise what would lose the change.
        let found = client.verify_firmware(None, &[]).await.unwrap();
        let all = found.problems.join("; ");
        let save = all.find("`flash save --yes -s switch`").unwrap();
        let restart = all.find("`restart --yes -s switch`");
        assert!(restart.is_none_or(|restart| save < restart), "{all}");
        client.save_to_flash(false).await.unwrap();
    }
}

/// What counts is whether the settings are there, and not whether it is known what started.
#[tokio::test]
async fn changes_can_be_saved_after_a_start_that_nobody_saw() {
    for lost in [false, true] {
        let bench = Bench::new().await;
        let mut client = bench.client();
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(3700);
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        bench.let_pass(86400);
        bench.pull_plug_for(4 * 3600);
        let set = |name: &str, value: &str| {
            let mut state = bench.fake.state();
            state.set("/system/settings", "", name, json!(value));
        };
        if lost {
            set("systemLocation", "factory");
        }
        let change = Change::parse("system", &["systemContact=mine"]).unwrap();
        let plan = client.plan(&change, Consent::default()).await.unwrap();
        client.apply(&plan, pending(), |_| {}).await.unwrap();
        if lost {
            let error = client.save_to_flash(false).await.unwrap_err();
            assert!(matches!(error, Error::FirmwareUnverified { .. }), "{error}");
            set("systemLocation", "Default Location");
        }
        // In the order in which it says what to do.
        let found = client.verify_firmware(None, &[]).await.unwrap();
        let all = found.problems.join("; ");
        let save = all.find("`flash save --yes -s switch`").unwrap();
        assert!(save < all.find("`restart --yes -s switch`").unwrap());
        client.save_to_flash(false).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.looks_good().await;
        let state = bench.fake.state();
        let contact = state.get("/system/settings", "", "systemContact");
        assert_eq!(contact, "mine");
    }
}

/// Another version can have more than the one that saved them.
#[tokio::test]
async fn settings_that_only_new_firmware_has_are_none_that_got_lost() {
    for verifies in [true, false] {
        let bench = Bench::new().await;
        let mut client = bench.client();
        bench.install().await.unwrap();
        client.activate(PartitionId::Two, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        let set = |name: &str| {
            let mut state = bench.fake.state();
            state.set("/system/settings", "", name, json!("new"));
            state.web_page_saves();
        };
        set("newName");
        if verifies {
            let found = bench.looks_good().await;
            assert_eq!(found.differences.unwrap().settings.len(), 1);
            assert!(
                found.notes.iter().any(|note| note.contains("has more")),
                "{:?}",
                found.notes
            );
        }
        client.save_to_flash(false).await.unwrap();
        let found = bench.looks_good().await;
        assert!(found.differences.unwrap().is_empty());
        // The version that saved them has no more than it had.
        set("otherName");
        let found = client.verify_firmware(None, &[]).await.unwrap();
        assert!(!found.is_good());
        // What is gone may be lost. If it is only called something else, that can be said.
        client.activate(PartitionId::One, |_| {}).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        {
            let mut state = bench.fake.state();
            let settings = state.running.get_mut("/system/settings").unwrap();
            settings.as_object_mut().unwrap().remove("systemContact");
        }
        let found = client.verify_firmware(None, &[]).await.unwrap();
        let all = found.problems.join("; ");
        assert!(
            all.contains("`flash save --yes --unverified -s switch`"),
            "{all}"
        );
        client.save_unverified_to_flash(false).await.unwrap();
        bench.looks_good().await;
    }
}

/// Nor do changes that this tool made since a start wait for a look, and the look for them.
#[tokio::test]
async fn changes_after_a_start_do_not_keep_it_from_being_verified() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    bench.install().await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.restart(|_| {}).await.unwrap();
    let change = Change::parse("system", &["systemContact=mine"]).unwrap();
    let plan = client.plan(&change, Consent::default()).await.unwrap();
    client.apply(&plan, pending(), |_| {}).await.unwrap();
    // What somebody else changed is something else.
    bench
        .fake
        .state()
        .set("/system/settings", "", "systemLocation", json!("factory"));
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!found.is_good());
    let error = client.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareUnverified { .. }), "{error}");
    bench.fake.state().set(
        "/system/settings",
        "",
        "systemLocation",
        json!("Default Location"),
    );
    let found = client.verify_firmware(None, &[]).await.unwrap();
    assert!(!found.is_good());
    assert!(
        found
            .problems
            .iter()
            .all(|problem| !problem.contains("are not what was saved")),
        "{:?}",
        found.problems
    );
    assert_eq!(bench.memory().verified, None);
    client.save_to_flash(false).await.unwrap();
    bench.looks_good().await;
}

/// Everything that has nothing to do with firmware, on a switch about whose firmware a lot is remembered.
#[tokio::test]
async fn ordinary_commands_go_on_working() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    let change = async |client: &mut Switch, contact: &str| {
        let set = format!("systemContact={contact}");
        let change = Change::parse("system", &[&set]).unwrap();
        let plan = client.plan(&change, Consent::default()).await.unwrap();
        client.apply(&plan, pending(), |_| {}).await.unwrap();
        client.save_to_flash(false).await.unwrap();
        let ports = [PortId::Physical(1)].into();
        client.clear_counters(&ports).await.unwrap();
        client.ping("192.0.2.1").await.unwrap();
        client.backup().await.unwrap();
        let facts = client.facts(&[]).await.unwrap();
        assert!(facts.unread.is_empty(), "{:?}", facts.unread);
        assert_eq!(facts.no_restart, None);
    };
    change(&mut client, "a").await;
    bench.install().await.unwrap();
    change(&mut client, "b").await;
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    change(&mut client, "c").await;
    client.restart(|_| {}).await.unwrap();
    bench.looks_good().await;
    change(&mut client, "d").await;
    client.restart(|_| {}).await.unwrap();
    // The next one, with what was before known to be good.
    bench.let_pass(4 * 86400);
    bench.looks_good().await;
    let installed = bench.install_newer().await.unwrap();
    assert_eq!(installed.partition, PartitionId::One);
    change(&mut client, "e").await;
    bench.unharmed();
    // After a start that nobody made.
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    bench.let_pass(3600);
    bench.pull_plug();
    change(&mut client, "f").await;
    bench.looks_good().await;
    change(&mut client, "g").await;
    client.restart(|_| {}).await.unwrap();
}
