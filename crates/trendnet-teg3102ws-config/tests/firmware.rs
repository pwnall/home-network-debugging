//! Firmware, against a fake switch, and made-up files.

mod support;

use std::collections::BTreeSet;
use std::future::{Future, pending, ready};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use support::firmware::{Ends, Part, Shown, make_older};
use support::made_up::{self, Firmware, KERNEL_CREATED};
use support::{FakeSwitch, SWITCH_MAC, State};
use trendnet_teg3102ws_config::firmware::{
    Checks, FirmwareMemory, Inspection, InstallOptions, Installed, OtherSwitch, PartitionId,
    ProblemKind, WriteEnd, WriteRecord,
};
use trendnet_teg3102ws_config::{
    Change, Consent, Error, PortId, Result, Store, Switch, Timing, health,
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
        set_up(&mut bench.fake.state());
        let mut client = bench.client();
        client.save_to_flash(false).await.unwrap();
        client.restart(|_| {}).await.unwrap();
        bench.let_pass(UP);
        bench.fake.state().received.clear();
        bench.fresh = bench.memory();
        bench
    }

    /// As if so many seconds passed. The switch goes on running.
    fn let_pass(&self, seconds: u64) {
        self.fake.state().uptime_base += seconds;
        self.change_memory(|memory| make_older(memory, seconds));
    }

    /// What somebody does who sets the switch's clock back, if the uptime goes along.
    fn set_clock_back(&self, seconds: u64) {
        let mut state = self.fake.state();
        state.set_clock(now() - seconds);
        state.uptime_follows_clock = true;
        state.clock_moved = -seconds.cast_signed();
    }

    fn client(&self) -> Switch {
        self.fake.client_in(self.directory.path())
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
        let memory = self.store().load().unwrap();
        memory.firmware_of(SWITCH_MAC.parse().unwrap())
    }

    fn change_memory(&self, change: impl FnOnce(&mut FirmwareMemory)) {
        let mac = SWITCH_MAC.parse().unwrap();
        self.store()
            .update(|memory| change(memory.firmware.entry(mac).or_default()))
            .unwrap();
    }

    /// Makes this tool remember a write that may go on, as if its run was killed.
    fn remember_writing(&self, record: WriteRecord) {
        self.store()
            .update(|memory| {
                let memory = memory.firmware.entry(record.mac).or_default();
                memory.writing = Some(record);
            })
            .unwrap();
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
        for _ in 0..2000 {
            if self.fake.state().firmware.is_writing() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!("nothing is written");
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
    bench.options.same_version = true;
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
        let bench = Bench::new().await;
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
        (Ends::Says("Firmware Check Fail"), "Firmware Check Fail"),
        (
            Ends::FinishesAs("Firmware Check Fail"),
            "Firmware Check Fail",
        ),
        (Ends::FinishesAs("None"), "not known whether"),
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
    assert!(matches!(bench.end(), WriteEnd::Refused(_)));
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
        state.firmware.ends = Ends::FinishesAs("None");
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
    bench.fake.state().firmware.ends = Ends::Never;
    let error = bench
        .with_timing(|timing| timing.write_limit = Duration::from_millis(500))
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    assert!(error.to_string().contains("do not pull its plug"));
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
    let seen = client
        .watch_write(pending(), |_| {})
        .await
        .unwrap()
        .unwrap();
    assert!(seen.written);
    assert_eq!(bench.end(), WriteEnd::Good);
    assert_eq!(bench.memory().writing, None);
    assert_eq!(bench.sent(), INSTALLING);
    client.save_to_flash(false).await.unwrap();
    assert!(
        client
            .watch_write(pending(), |_| {})
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_write_is_over_after_a_restart() {
    let bench = Bench::new().await;
    bench.fake.state().firmware.ends = Ends::Never;
    bench
        .with_timing(|timing| timing.write_limit = Duration::from_millis(300))
        .install(&bench.file(), &bench.options, |_| Ok(()), pending(), |_| {})
        .await
        .unwrap_err();
    // Somebody pulled the plug.
    bench.fake.state().power_cycle();
    // While it says that it is at it, that counts more.
    bench.fake.state().firmware.status = "Image Writing".to_owned();
    let error = bench.client().restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    bench.fake.state().firmware.status = "None".to_owned();
    let ports = [PortId::Physical(1)].into();
    bench.client().clear_counters(&ports).await.unwrap();
    let written = bench.memory().written.unwrap();
    assert_eq!(written.end, Some(WriteEnd::Restarted));
    assert!(written.restarted);
    assert_eq!(bench.memory().writing, None);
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

/// Neither this computer's clock nor the switch's makes time pass, if the other one does not say so.
#[tokio::test]
async fn a_write_is_waited_for_whatever_the_clocks_say() {
    for (ago, uptime) in [(7200, UP), (0, UP - 7200), (7200, 2 * UP)] {
        let bench = Bench::new().await;
        let mut record = some_record();
        record.when.unix_time = now() - ago;
        record.when.uptime_s = uptime;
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

/// The uptime may go along with the clock. Nobody knows.
#[tokio::test]
async fn a_clock_that_is_set_back_does_not_end_a_write() {
    // Of a run that was killed.
    let bench = Bench::new().await;
    let mut record = some_record();
    record.when.unix_time = now();
    record.when.uptime_s = UP;
    bench.remember_writing(record);
    for back in [50_000, 99_000, 200_000] {
        bench.set_clock_back(back);
        let status = bench.client().firmware_status().await.unwrap();
        assert!(status.memory.writing.is_some(), "{back}");
        let error = bench.client().restart(|_| {}).await.unwrap_err();
        assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
    }
    // While it is followed, and the switch does not say anything about it. The answers get lost for a moment as well.
    for silent in [false, true] {
        let bench = Bench::new().await;
        bench.fake.state().lies.insert(ADVANCED.to_owned());
        let mut client = bench.with_timing(|timing| timing.write_limit = Duration::from_secs(60));
        let took = tokio::sync::Notify::new();
        let file = bench.file();
        let install = client.install(
            &file,
            &bench.options,
            |_| Ok(()),
            pending(),
            |said| {
                if said.contains("took the request") {
                    bench.set_clock_back(50_000);
                    if silent {
                        bench.fake.state().failing_reads = 9;
                    }
                    took.notify_one();
                }
            },
        );
        // However long everything before that takes.
        let enough = async {
            took.notified().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        };
        tokio::select! {
            ended = install => panic!("{silent}: {ended:?}"),
            () = enough => {}
        }
        let error = bench.client().restart(|_| {}).await.unwrap_err();
        assert!(matches!(error, Error::FirmwareWriting { .. }), "{error}");
        assert!(bench.memory().writing.is_some());
        assert_eq!(bench.sent(), INSTALLING);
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
    let memory = bench.store().load().unwrap();
    assert_eq!(memory.firmware_of(mac).writing, Some(record));
}

/// Some hours ago, for a write of which this switch knows nothing.
fn some_record() -> WriteRecord {
    let shown = json!({"version": "IMG-1.00.16", "size": 20_754_097, "created": "2026/4/8_11:36"});
    serde_json::from_value(json!({
        "mac": SWITCH_MAC, "partition": 2, "version": "1.00.17", "sha256": "", "unix_time": now() - 10_000,
        "uptime_s": UP - 10_000, "before": {"active": 1, "first": shown, "second": shown}, "expected": {},
    }))
    .unwrap()
}

#[tokio::test]
async fn switches_are_updated_one_after_the_other() {
    let mut bench = Bench::new().await;
    let others = tempfile::tempdir().unwrap();
    let store = Store::open(others.path(), "switch2").unwrap();
    let mac = support::OTHER_SWITCH_MAC.parse().unwrap();
    let begin = |store: &Store| {
        store
            .update(|memory| {
                let memory = memory.firmware.entry(mac).or_default();
                memory.writing = Some(some_record());
            })
            .unwrap();
    };
    begin(&store);
    bench.options.others = vec![OtherSwitch {
        key: "switch2".to_owned(),
        store: store.clone(),
        mac: None,
    }];
    let error = bench.install().await.unwrap_err();
    assert!(problems(&error)[0].contains("switch2"), "{error}");
    assert!(untouched(&bench.fake.state()));
    // Another run began with that one while the file was uploaded here.
    let write = store.load().unwrap();
    assert!(!write.firmware.is_empty());
    store.update(|memory| memory.firmware.clear()).unwrap();
    let error = bench
        .install_until(pending(), |said| {
            if said.contains("check the file") {
                begin(&store);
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
    // One that is too busy to tell may be just that.
    bench.fake.state().firmware.status = "None".to_owned();
    for status in [401, 403, 500, 503] {
        bench.fake.state().firmware.upgrade_status_fails = Some(status);
        assert!(client.restart(|_| {}).await.is_err(), "{status}");
        assert!(client.save_to_flash(false).await.is_err(), "{status}");
        assert!(untouched(&bench.fake.state()));
    }
    // One that has no such request can be restarted.
    bench.fake.state().firmware.upgrade_status_fails = Some(404);
    client.save_to_flash(false).await.unwrap();
    {
        let mut state = bench.fake.state();
        state.firmware.upgrade_status_fails = None;
        state.firmware.does_not_tell = true;
    }
    client.restart(|_| {}).await.unwrap();
}

/// That it is finished stays so until the next start, whoever writes then.
#[tokio::test]
async fn a_write_of_somebody_else_after_one_of_this_tool_is_noticed() {
    let bench = Bench::new().await;
    bench.install().await.unwrap();
    {
        // A page with the same file, which suggests the active partition.
        let mut state = bench.fake.state();
        let firmware = &mut state.firmware;
        firmware.write_time = Duration::from_secs(60);
        firmware.upload(Some(vec![Part {
            name: "file".to_owned(),
            file_name: "x".to_owned(),
            kind: "x".to_owned(),
            contents: bench.firmware.imag(),
        }]));
        firmware.check();
        let page = json!({"upgradePartition": 1, "upgradeImageChecked": true, "reboot": false});
        firmware.patch(&page).unwrap();
        // What the page does is none of this tool's faults.
        firmware.harm.clear();
        assert_eq!(
            firmware.show_upgrade(),
            json!({"upgradeFinish": true, "upgradeStatus": "Image Erasing"})
        );
    }
    let mut client = bench.client();
    let error = client.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    let error = client.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::FirmwareBusy { .. }), "{error}");
    let error = client.activate(PartitionId::Two, |_| {}).await.unwrap_err();
    assert!(problems(&error)[0].contains("is writing"), "{error}");
    assert_eq!(bench.sent(), INSTALLING);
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
    let newer = inspect(&Firmware::version("1.00.18"));
    let mut client = bench.client();
    let plan = client.plan_install(&newer, &bench.options).await.unwrap();
    assert!(!plan.is_possible());
    assert_eq!(plan.partition, None);
}

/// Whoever installs with the web page does not have to do without this tool from then on.
#[tokio::test]
async fn a_version_that_somebody_else_installed_is_got_used_to() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    client.activate(PartitionId::One, |_| {}).await.unwrap();
    {
        let mut state = bench.fake.state();
        for partition in [1, 2] {
            state.firmware.put(partition, Shown::version("1.00.17"));
        }
        state.power_cycle();
        state.uptime_base = 2 * 3600;
    }
    let newer = inspect(&Firmware::version("1.00.18"));
    let plan = client.plan_install(&newer, &bench.options).await.unwrap();
    assert!(!plan.is_possible());
    client.restart(|_| {}).await.unwrap();
    bench.let_pass(2 * 3600);
    let plan = client.plan_install(&newer, &bench.options).await.unwrap();
    assert!(plan.is_possible(), "{:?}", plan.problems);
    assert_eq!(plan.partition, Some(PartitionId::Two));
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

/// Somebody sets a clock after this tool chose the other partition.
#[tokio::test]
async fn a_choice_is_not_forgotten_because_a_clock_was_set() {
    // The switch's, if the uptime goes along.
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    for back in [50_000, 99_000, 200_000] {
        bench.set_clock_back(back);
        bench.install().await.unwrap_err();
        assert!(!bench.memory().activated.unwrap().restarted, "{back}");
    }
    bench.unharmed();
    // This computer's, which was an hour behind.
    let bench = Bench::new().await;
    bench.fake.state().uptime_base = 600;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.let_pass(4800);
    bench.install().await.unwrap_err();
    bench.change_memory(|memory| make_older(memory, 3600));
    bench.install().await.unwrap_err();
    assert!(!bench.memory().activated.unwrap().restarted);
    bench.unharmed();
}

/// The switch ignores the request, and its clock is set back at the same moment.
#[tokio::test]
async fn a_restart_that_was_only_a_clock_is_not_a_start() {
    let bench = Bench::new().await;
    let mut client = bench.client();
    client.activate(PartitionId::Two, |_| {}).await.unwrap();
    bench.fake.state().restarts = false;
    let _ = client
        .restart(|said| {
            if said.contains("took the request") {
                bench.set_clock_back(50_000);
            }
        })
        .await;
    let memory = bench.memory();
    assert_eq!(memory.started, None);
    assert!(!memory.activated.unwrap().restarted);
    bench.install().await.unwrap_err();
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
        problems.contains("`firmware activate 1 -s switch`"),
        "{problems}"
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
        found.problems[0].contains("could not start from that one"),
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
    bench.fake.state().power_cycle();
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
    for ends in [Ends::Finishes, Ends::FinishesAs("None")] {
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
async fn settings_are_not_saved_before_new_firmware_was_looked_at() {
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
