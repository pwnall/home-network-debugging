//! The library against a fake gateway.

mod support;

use std::future::pending;
use std::time::Duration;

use att_bgw320_config::actions::{NetworkTest, PingSummary, Prefer, Pressed, Reset, Step};
use att_bgw320_config::error::Aftermath;
use att_bgw320_config::guard::{ConnectionCheck, Probe, UndoReason};
use att_bgw320_config::{
    AccessCode, Change, Error, Gateway, Guard, Guarded, Page, SessionStore, Snapshot,
};
use support::{CODE, DEFAULT_CODE, FakeGateway, WIFI_KEY};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn syslog_on() -> Vec<Change> {
    vec![
        // Out of order on purpose: the pulldown unlocks the others.
        Change::new("location", "192.0.2.9"),
        Change::new("port", "1514"),
        Change::new("syslog", "on"),
    ]
}

#[tokio::test]
async fn logs_in_once_and_only_when_needed() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    gateway.read(Page::SysInfo).await.unwrap();
    assert_eq!(fake.state().login_attempts, 0);
    gateway.read(Page::Syslog).await.unwrap();
    gateway.read(Page::EventNotifications).await.unwrap();
    gateway.read(Page::EventNotifications).await.unwrap();
    assert_eq!(fake.state().login_attempts, 1);
    assert_eq!(fake.state().session_count(), 1);
}

#[tokio::test]
async fn a_client_without_a_code_can_read_open_pages() {
    let fake = FakeGateway::start().await;
    let mut gateway = Gateway::new(&fake.host(), None).unwrap();
    gateway.read(Page::SysInfo).await.unwrap();
    assert!(gateway.can_read(Page::SysInfo));
    assert!(!gateway.can_read(Page::Syslog));
    let error = gateway.read(Page::Syslog).await.unwrap_err();
    assert!(
        matches!(error, Error::AccessCodeNeeded(Page::Syslog)),
        "{error}"
    );
}

#[tokio::test]
async fn a_rejected_code_is_not_tried_again() {
    let fake = FakeGateway::start().await;
    fake.state().code = "another".to_owned();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session");
    for _ in 0..3 {
        let store = SessionStore::open(&path, || ()).unwrap();
        let mut gateway = fake.client().with_session(store);
        let error = gateway.read(Page::Syslog).await.unwrap_err();
        assert!(matches!(error, Error::AccessCodeRejected { .. }), "{error}");
        assert!(!error.to_string().contains(CODE));
    }
    assert_eq!(fake.state().login_attempts, 1);

    // The user fixed the code on the gateway.
    fake.state().code = CODE.to_owned();
    let store = SessionStore::open(&path, || ()).unwrap();
    let mut gateway = fake.client().with_session(store);
    gateway.forget_rejection().unwrap();
    gateway.read(Page::Syslog).await.unwrap();
}

#[tokio::test]
async fn runs_share_a_session() {
    let fake = FakeGateway::start().await;
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..5 {
        let store = SessionStore::open(&dir.path().join("session"), || ()).unwrap();
        let mut gateway = fake.client().with_session(store);
        gateway.read(Page::Syslog).await.unwrap();
    }
    assert_eq!(fake.state().session_count(), 1);
    assert_eq!(fake.state().login_attempts, 1);
}

#[tokio::test]
async fn full_session_tables_are_reported() {
    let fake = FakeGateway::start().await;
    fake.state().max_sessions = 0;
    fake.client().read(Page::SysInfo).await.unwrap();
    let error = fake.client().read(Page::Syslog).await.unwrap_err();
    assert!(matches!(error, Error::SessionsFull), "{error}");
    assert_eq!(fake.state().login_attempts, 0);
}

#[tokio::test]
async fn ended_sessions_are_renewed_for_reading_but_forms_are_not_resubmitted() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    let doc = gateway.read(Page::EventNotifications).await.unwrap();
    fake.state().expire_sessions();
    let form = &doc.forms[0];
    let body = form
        .submission(Page::EventNotifications, Some("Save"))
        .unwrap();
    let error = gateway
        .submit(Page::EventNotifications, &form.action, body)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::SessionEnded(_)), "{error}");
    assert_eq!(fake.state().saves, 0);
    gateway.read(Page::EventNotifications).await.unwrap();
    assert_eq!(fake.state().login_attempts, 2);
}

#[tokio::test]
async fn pulldowns_unlock_the_settings_that_depend_on_them() {
    let fake = FakeGateway::start().await;
    let applied = fake
        .client()
        .apply(Page::Syslog, &syslog_on())
        .await
        .unwrap();
    let names: Vec<_> = applied
        .diffs
        .iter()
        .map(|diff| diff.name.as_str())
        .collect();
    assert_eq!(names, ["location", "port", "syslog"]);
    assert_eq!(applied.message.as_deref(), Some("Changes saved"));
    let state = fake.state();
    assert_eq!(state.get("syslog", "syslog"), "on");
    assert_eq!(state.get("syslog", "location"), "192.0.2.9");
    assert_eq!(state.get("syslog", "port"), "1514");
    assert_eq!(state.saves, 1);
}

#[tokio::test]
async fn checkboxes_can_be_turned_off_and_on() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    for value in ["off", "on"] {
        gateway
            .apply(Page::EventNotifications, &[Change::new("bbevent", value)])
            .await
            .unwrap();
        assert_eq!(fake.state().get("events", "bbevent"), value);
    }
}

#[tokio::test]
async fn partly_kept_changes_are_rolled_back() {
    let fake = FakeGateway::start().await;
    let before = fake.state().settings.clone();
    let error = fake
        .client()
        .apply(Page::Syslog, &[Change::new("syslog", "on")])
        .await
        .unwrap_err();
    let Error::Rejected {
        message, outcome, ..
    } = &error
    else {
        panic!("{error}");
    };
    assert!(message.contains("invalid IP address"));
    let Aftermath::RolledBack(diffs) = outcome else {
        panic!("{outcome}");
    };
    assert_eq!(diffs[0].name, "syslog");
    assert_eq!(fake.state().settings, before);
}

#[tokio::test]
async fn claims_of_the_gateway_are_verified() {
    let fake = FakeGateway::start().await;
    fake.state().lies = true;
    let error = fake
        .client()
        .apply(Page::FirewallAdvanced, &[Change::new("algsip", "on")])
        .await
        .unwrap_err();
    let Error::NotApplied { wrong, outcome, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(wrong[0].after.as_deref(), Some("off"));
    assert_eq!(*outcome, Aftermath::Unchanged);
}

#[tokio::test]
async fn settings_that_are_right_already_are_not_saved() {
    let fake = FakeGateway::start().await;
    let applied = fake
        .client()
        .apply(Page::FirewallAdvanced, &[Change::new("algsip", "Off")])
        .await
        .unwrap();
    assert!(applied.diffs.is_empty());
    assert_eq!(fake.state().saves, 0);
    // Only the login.
    assert_eq!(fake.state().posts(), 1);
}

#[tokio::test]
async fn impossible_changes_are_not_sent() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    let mut fail = async |page, name: &str, value: &str| {
        gateway
            .apply(page, &[Change::new(name, value)])
            .await
            .unwrap_err()
    };
    let error = fail(Page::Syslog, "port", "1").await;
    assert!(matches!(error, Error::FieldDisabled { .. }), "{error}");
    let error = fail(Page::Syslog, "prot", "1").await;
    assert!(error.to_string().contains("port"), "{error}");
    let error = fail(Page::FirewallAdvanced, "algsip", "maybe").await;
    assert!(matches!(error, Error::InvalidValue { .. }), "{error}");
    let error = fail(Page::Fiber, "x", "1").await;
    assert!(matches!(error, Error::Unexpected { .. }), "{error}");
    assert_eq!(fake.state().posts(), 1);
}

#[tokio::test]
async fn unknown_questions_are_not_answered() {
    let fake = FakeGateway::start().await;
    fake.state().asks = true;
    let error = fake
        .client()
        .apply(Page::FirewallAdvanced, &[Change::new("algsip", "on")])
        .await
        .unwrap_err();
    let Error::ConfirmationNeeded {
        buttons, outcome, ..
    } = &error
    else {
        panic!("{error}");
    };
    assert_eq!(buttons, &["Continue", "Cancel"]);
    assert_eq!(*outcome, Aftermath::Unchanged);
    assert!(
        !fake
            .state()
            .requests
            .iter()
            .any(|r| r.starts_with("POST") && r.contains("restart"))
    );
}

#[tokio::test]
async fn changes_whose_answer_is_lost_are_recognized() {
    let change = [Change::new("algsip", "on")];
    let page = Page::FirewallAdvanced;
    // The gateway is busy with the change, or does something unknown after it.
    for (failing, sends_to) in [(1, None), (0, Some("crestart"))] {
        let fake = FakeGateway::start().await;
        fake.state().failing_after_save = failing;
        fake.state().sends_to = sends_to;
        let applied = fake.client().apply(page, &change).await.unwrap();
        assert_eq!(applied.diffs.len(), 1);
        assert_eq!(fake.state().get("dosprotect", "algsip"), "on");
    }
    // The gateway did not store it.
    let fake = FakeGateway::start().await;
    fake.state().sends_to = Some("crestart");
    fake.state().lies = true;
    let error = fake.client().apply(page, &change).await.unwrap_err();
    assert!(
        matches!(
            &error,
            Error::Interrupted {
                outcome: Aftermath::Unchanged,
                ..
            }
        ),
        "{error}"
    );
}

#[tokio::test]
async fn changes_behind_a_question_are_rolled_back() {
    let fake = FakeGateway::start().await;
    fake.state().sends_to = Some("restart");
    let error = fake
        .client()
        .apply(Page::FirewallAdvanced, &[Change::new("algsip", "on")])
        .await
        .unwrap_err();
    let Error::ConfirmationNeeded { outcome, .. } = &error else {
        panic!("{error}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack(_)), "{outcome}");
    assert_eq!(fake.state().get("dosprotect", "algsip"), "off");
}

#[tokio::test]
async fn pulldowns_can_unlock_pulldowns() {
    let fake = FakeGateway::start().await;
    fake.state()
        .settings
        .get_mut("ippass")
        .unwrap()
        .insert("allocmode".into(), "normal".into());
    let changes = [
        Change::new("passmac", "02:00:00:00:00:01"),
        Change::new("passmode", "dhcps-fixed"),
        Change::new("allocmode", "passthrough"),
    ];
    let mut gateway = fake.client();
    let before = gateway.settings(Page::IpPassthrough).await.unwrap();
    let applied = gateway.apply(Page::IpPassthrough, &changes).await.unwrap();
    assert_eq!(applied.diffs.len(), 3);
    assert_eq!(fake.state().get("ippass", "passmac"), "02:00:00:00:00:01");
    assert_eq!(before.fields["allocmode"].value, "normal");
}

#[tokio::test]
async fn rejections_are_remembered_whatever_happens_next() {
    for (page_status, code_status) in [(Some(503), None), (Some(302), None), (None, Some(403))] {
        let fake = FakeGateway::start().await;
        fake.state().code = "another".to_owned();
        fake.state().login_page_status = page_status;
        fake.state().wrong_code_status = code_status;
        let dir = tempfile::tempdir().unwrap();
        for name in ["192.0.2.1.cli", "192.0.2.1.monitor", "192.0.2.1.cli"] {
            let store = SessionStore::open(&dir.path().join(name), || ()).unwrap();
            let mut gateway = fake.client().with_session(store);
            let error = gateway.read(Page::Syslog).await.unwrap_err();
            assert!(matches!(error, Error::AccessCodeRejected { .. }), "{error}");
        }
        assert_eq!(fake.state().login_attempts, 1);
    }
}

#[tokio::test]
async fn failures_that_say_nothing_about_the_code_are_not_rejections() {
    let fake = FakeGateway::start().await;
    fake.state().code = "another".to_owned();
    fake.state().wrong_code_status = Some(503);
    let mut gateway = fake.client();
    let error = gateway.read(Page::Syslog).await.unwrap_err();
    assert!(
        matches!(error, Error::Status { status: 503, .. }),
        "{error}"
    );
    fake.state().code = CODE.to_owned();
    gateway.read(Page::Syslog).await.unwrap();
}

#[tokio::test]
async fn a_code_that_was_rejected_can_become_right() {
    let fake = FakeGateway::start().await;
    let default = AccessCode::new(DEFAULT_CODE);
    let mut gateway = Gateway::new(&fake.host(), Some(default.clone())).unwrap();
    gateway.read(Page::Syslog).await.unwrap_err();
    gateway.reset_access_code(&default).await.unwrap();
    gateway.read(Page::Syslog).await.unwrap();
}

#[tokio::test]
async fn code_changes_are_told_apart_from_failures_to_check_them() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    gateway.read(Page::Syslog).await.unwrap();
    let sessions = fake.state().session_count();
    fake.state().max_sessions = sessions;
    let error = gateway
        .set_access_code(&AccessCode::new(CODE), &AccessCode::new("made-up-code-2"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, Error::CodeNotChecked { certain: true, .. }),
        "{error}"
    );
    assert_eq!(fake.state().code, "made-up-code-2");
    // The session that changed the code still works.
    gateway.read(Page::Syslog).await.unwrap();

    // A reset only needs one session.
    fake.state().max_sessions = sessions + 1;
    gateway
        .reset_access_code(&AccessCode::new(DEFAULT_CODE))
        .await
        .unwrap();
}

#[tokio::test]
async fn snapshots_have_all_settings_but_no_secrets() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    let before = gateway.snapshot().await.unwrap();
    assert_eq!(before.software, "6.40.4");
    assert_eq!(before.pages["syslog"].fields["syslog"], "off");
    assert_eq!(before.pages["syslog"].inactive["port"], "514");
    let text = serde_json::to_string(&before).unwrap();
    assert!(!text.contains(WIFI_KEY), "{text}");

    gateway.apply(Page::Syslog, &syslog_on()).await.unwrap();
    let after = gateway.snapshot().await.unwrap();
    let read: Snapshot = serde_json::from_str(&text).unwrap();
    let mut names: Vec<_> = read
        .diff(&after)
        .into_iter()
        .map(|diff| diff.name)
        .collect();
    names.sort();
    assert_eq!(names, ["level", "location", "port", "syslog"]);
}

fn quick_guard(probe: Probe) -> Guard {
    Guard {
        hold: Duration::from_millis(100),
        grace: Duration::from_millis(100),
        retry: Duration::from_millis(10),
        checks: vec![ConnectionCheck {
            name: "test".to_owned(),
            probes: vec![probe],
        }],
    }
}

#[tokio::test]
async fn guarded_changes_are_kept_while_the_connection_works() {
    let fake = FakeGateway::start().await;
    let guard = quick_guard(Probe::tcp(*fake.server.address()));
    let result = fake
        .client()
        .apply_guarded(
            Page::FirewallAdvanced,
            &[Change::new("reflexive", "on")],
            &guard,
            pending(),
            |_| (),
        )
        .await
        .unwrap();
    let Guarded::Kept(applied, report) = result else {
        panic!("{result:?}");
    };
    assert_eq!(applied.diffs.len(), 1);
    assert_eq!(report.failed_rounds, 0);
    assert_eq!(fake.state().get("dosprotect", "reflexive"), "on");
}

#[tokio::test]
async fn guarded_changes_are_undone_when_the_connection_breaks() {
    let fake = FakeGateway::start().await;
    let before = fake.state().settings.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guard = quick_guard(Probe::tcp(listener.local_addr().unwrap()));
    let mut listener = Some(listener);
    let result = fake
        .client()
        .apply_guarded(
            Page::IpPassthrough,
            &[
                Change::new("passmode", "dhcps-fixed"),
                Change::new("passmac", "02:00:00:00:00:01"),
            ],
            &guard,
            pending(),
            |text| {
                if text.starts_with("changed") {
                    listener.take();
                }
            },
        )
        .await
        .unwrap();
    let Guarded::Undone {
        reason,
        outcome,
        report,
    } = result
    else {
        panic!("{result:?}");
    };
    assert!(
        matches!(reason, UndoReason::ConnectionFailed(_)),
        "{reason}"
    );
    assert!(matches!(outcome, Aftermath::RolledBack(_)), "{outcome}");
    assert!(report.failed_rounds > 0);
    let now = fake.state().settings.clone();
    assert_eq!(now["ippass"]["passmode"], before["ippass"]["passmode"]);
}

#[tokio::test]
async fn guarded_changes_are_undone_when_told_to_stop() {
    let fake = FakeGateway::start().await;
    let mut guard = quick_guard(Probe::tcp(*fake.server.address()));
    guard.hold = Duration::from_secs(60);
    let result = fake
        .client()
        .apply_guarded(
            Page::FirewallAdvanced,
            &[Change::new("reflexive", "on")],
            &guard,
            tokio::time::sleep(Duration::from_millis(300)),
            |_| (),
        )
        .await
        .unwrap();
    assert!(
        matches!(&result, Guarded::Undone { reason, .. } if *reason == UndoReason::Stopped),
        "{result:?}"
    );
    assert_eq!(fake.state().get("dosprotect", "reflexive"), "off");
}

#[tokio::test]
async fn guards_that_are_stopped_early_change_nothing() {
    let fake = FakeGateway::start().await;
    let guard = quick_guard(Probe::tcp(*fake.server.address()));
    let result = fake
        .client()
        .apply_guarded(
            Page::FirewallAdvanced,
            &[Change::new("reflexive", "on")],
            &guard,
            std::future::ready(()),
            |_| (),
        )
        .await
        .unwrap();
    assert!(
        matches!(
            &result,
            Guarded::Undone {
                reason: UndoReason::Stopped,
                outcome: Aftermath::Unchanged,
                ..
            }
        ),
        "{result:?}"
    );
    assert_eq!(fake.state().saves, 0);
}

#[tokio::test]
async fn guards_try_again_when_the_gateway_refuses_to_undo() {
    let fake = FakeGateway::start().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guard = quick_guard(Probe::tcp(listener.local_addr().unwrap()));
    let mut listener = Some(listener);
    let result = fake
        .client()
        .apply_guarded(
            Page::FirewallAdvanced,
            &[Change::new("reflexive", "on")],
            &guard,
            pending(),
            |text| {
                if text.starts_with("changed") {
                    listener.take();
                    fake.state().refusing = 1;
                }
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(
            &result,
            Guarded::Undone {
                outcome: Aftermath::RolledBack(_),
                ..
            }
        ),
        "{result:?}"
    );
    assert_eq!(fake.state().get("dosprotect", "reflexive"), "off");
}

#[tokio::test]
async fn guards_undo_changes_that_fail_halfway() {
    let fake = FakeGateway::start().await;
    let before = fake.state().settings.clone();
    let guard = quick_guard(Probe::tcp(*fake.server.address()));
    // Stored, but the settings can neither be read back nor changed for a while.
    fake.state().locks_out_after_save = true;
    let mut failures = 0;
    let result = fake
        .client()
        .apply_guarded(
            Page::FirewallAdvanced,
            &[Change::new("algsip", "on")],
            &guard,
            pending(),
            |text| {
                if text.starts_with("cannot undo") {
                    failures += 1;
                    if failures == 3 {
                        let mut state = fake.state();
                        assert_eq!(state.get("dosprotect", "algsip"), "on");
                        state.max_sessions = 16;
                        state.locks_out_after_save = false;
                    }
                }
            },
        )
        .await
        .unwrap();
    let Guarded::Undone {
        reason, outcome, ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert!(matches!(reason, UndoReason::RequestFailed(_)), "{reason}");
    assert!(matches!(outcome, Aftermath::RolledBack(_)), "{outcome}");
    assert_eq!(failures, 3);
    assert_eq!(fake.state().settings, before);
}

#[tokio::test]
async fn nothing_is_changed_if_there_is_no_connection_to_guard() {
    let fake = FakeGateway::start().await;
    let guard = quick_guard(Probe::tcp("127.0.0.1:1".parse().unwrap()));
    let error = fake
        .client()
        .apply_guarded(
            Page::FirewallAdvanced,
            &[Change::new("reflexive", "on")],
            &guard,
            pending(),
            |_| (),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Unavailable { .. }), "{error}");
    assert_eq!(fake.state().saves, 0);
}

#[tokio::test]
async fn lists_are_edited_step_by_step() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    let set = |name: &str, value: &str| Step::Set(Change::new(name, value));
    let press = |name: &str| Step::Press(name.to_owned());
    let page = Page::CustomServices;
    let bad = [
        set("Service", "game"),
        set("extMinPort", "70000"),
        press("Add"),
    ];
    let error = gateway.run_steps(page, &bad).await.unwrap_err();
    assert!(matches!(&error, Error::Rejected { message, .. } if message.contains("1-65535")));
    assert!(fake.state().services.is_empty());

    let good = [
        set("Service", "game"),
        set("extMinPort", "7000"),
        press("Add"),
    ];
    gateway.run_steps(page, &good).await.unwrap();
    let settings = gateway.settings(page).await.unwrap();
    assert!(
        settings.entries.iter().any(|row| row[0] == "game"),
        "{settings:?}"
    );

    let remove = format!("Remove_{}", fake.state().services[0].0);
    gateway.run_steps(page, &[press(&remove)]).await.unwrap();
    assert!(fake.state().services.is_empty());
}

#[tokio::test]
async fn tests_of_the_gateway_are_waited_for() {
    let fake = FakeGateway::start().await;
    let output = fake
        .client()
        .network_test(NetworkTest::Ping, "192.0.2.1", Prefer::Ipv4)
        .await
        .unwrap();
    assert!(output.starts_with("PING 192.0.2.1"), "{output}");
    assert_eq!(PingSummary::parse(&output).unwrap().avg_ms, Some(2.0));
}

#[tokio::test]
async fn samples_combine_the_status_pages() {
    let fake = FakeGateway::start().await;
    let sample = fake.client().sample(true).await.unwrap();
    assert_eq!(sample.uptime, Some(2 * 86400));
    assert_eq!(sample.wan.tx_bytes, Some(2000));
    assert_eq!(sample.ports[0].mbps, Some(100));
    assert_eq!(sample.nat_sessions, Some(3));
    assert_eq!(sample.rx_dbm, None);
}

#[tokio::test]
async fn access_codes_can_be_changed_and_reset() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    let new = AccessCode::new("made-up-code-2");
    gateway
        .set_access_code(&AccessCode::new(CODE), &new)
        .await
        .unwrap();
    assert_eq!(fake.state().code, "made-up-code-2");

    let wrong = gateway
        .reset_access_code(&AccessCode::new("x"))
        .await
        .unwrap_err();
    assert!(matches!(wrong, Error::AccessCodeRejected { .. }), "{wrong}");
    assert_eq!(fake.state().code, "made-up-code-2");

    let attempts = fake.state().login_attempts;
    gateway
        .reset_access_code(&AccessCode::new(DEFAULT_CODE))
        .await
        .unwrap();
    // The reset, and one login to check it. The old code is not tried.
    assert_eq!(fake.state().login_attempts, attempts + 2);
    assert_eq!(fake.state().code, DEFAULT_CODE);
}

#[tokio::test]
async fn resets_press_the_right_button_once() {
    let fake = FakeGateway::start().await;
    let pressed = fake.client().reset(Reset::Connection).await.unwrap();
    assert_eq!(pressed, Pressed::Done);
    let posts: Vec<_> = fake
        .state()
        .requests
        .iter()
        .filter(|request| request.starts_with("POST") && !request.contains("login"))
        .cloned()
        .collect();
    assert_eq!(posts, ["POST /cgi-bin/reset.ha"]);
    // The fake gateway has no other button.
    let error = fake.client().reset(Reset::Factory).await.unwrap_err();
    assert!(matches!(error, Error::NoSuchButton { .. }), "{error}");
}

#[tokio::test]
async fn restarts_are_waited_for() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    let uptime = gateway.system_info().await.unwrap().uptime;
    assert_eq!(gateway.reset(Reset::Restart).await.unwrap(), Pressed::Done);
    assert!(
        fake.state()
            .requests
            .contains(&"GET /cgi-bin/restarting.ha".to_owned())
    );
    let (limit, poll) = (Duration::from_secs(5), Duration::from_millis(20));
    gateway.wait_for_restart(uptime, limit, poll).await.unwrap();
}

#[tokio::test]
async fn restarts_that_do_not_happen_are_noticed() {
    let fake = FakeGateway::start().await;
    fake.state().restarts = false;
    let mut gateway = fake.client();
    let uptime = gateway.system_info().await.unwrap().uptime;
    gateway.reset(Reset::Restart).await.unwrap();
    let (limit, poll) = (Duration::from_millis(200), Duration::from_millis(20));
    let error = gateway
        .wait_for_restart(uptime, limit, poll)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::TimedOut { .. }), "{error}");

    fake.state().reset_asks = true;
    let pressed = gateway.reset(Reset::Restart).await.unwrap();
    assert!(matches!(pressed, Pressed::Question(_)), "{pressed:?}");
}

/// A gateway that shows the page with the resets once. It then goes away, after it read the next request
/// if `reads`.
async fn vanishing_gateway(reads: bool) -> Gateway {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut request = [0; 4096];
        let (mut first, _) = listener.accept().await.unwrap();
        let _ = first.read(&mut request).await.unwrap();
        let page = r#"<h1>Resets</h1><form action="/cgi-bin/reset.ha"><input type="submit"
            name="ResetConn" value="Reset Connection"></form>"#;
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
            page.len()
        );
        if reads {
            first.write_all(answer.as_bytes()).await.unwrap();
            drop(first);
            let (mut second, _) = listener.accept().await.unwrap();
            let _ = second.read(&mut request).await.unwrap();
        } else {
            // Nobody can connect any more when the answer arrives.
            drop(listener);
            first.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    Gateway::new(&host, None).unwrap()
}

#[tokio::test]
async fn buttons_count_as_pressed_once_the_gateway_got_the_request() {
    let mut gateway = vanishing_gateway(true).await;
    assert_eq!(
        gateway.reset(Reset::Connection).await.unwrap(),
        Pressed::Done
    );
    let mut gateway = vanishing_gateway(false).await;
    let error = gateway.reset(Reset::Connection).await.unwrap_err();
    assert!(matches!(error, Error::Http { .. }), "{error}");
}

#[tokio::test]
async fn forms_do_not_open_pages_that_act() {
    let fake = FakeGateway::start().await;
    let steps = [Step::Press("Restart".to_owned())];
    let error = fake
        .client()
        .run_steps(Page::Resets, &steps)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("restarting.ha"), "{error}");
    assert_eq!(fake.state().uptime, "2:00:00:00");
}

#[tokio::test]
async fn forms_that_are_not_submitted_are_errors() {
    let fake = FakeGateway::start().await;
    let steps = [Step::Set(Change::new("Service", "game"))];
    let error = fake
        .client()
        .run_steps(Page::CustomServices, &steps)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("button"), "{error}");
    assert_eq!(fake.state().posts(), 0);
}

#[tokio::test]
async fn unreachable_gateways_are_reported() {
    let mut gateway = Gateway::new("127.0.0.1:1", None).unwrap();
    let error = gateway.read(Page::SysInfo).await.unwrap_err();
    assert!(matches!(error, Error::Http { .. }), "{error}");
}

#[tokio::test]
async fn reading_every_page_requests_nothing_else() {
    let fake = FakeGateway::start().await;
    let mut gateway = fake.client();
    for &page in Page::ALL {
        // The fake gateway does not have all of them.
        let _ = gateway.read(page).await;
    }
    for request in &fake.state().requests {
        let (method, path) = request.split_once(' ').unwrap();
        assert!(Page::from_path(path).is_some(), "{request}");
        assert!(method == "GET" || path.contains("login"), "{request}");
    }
}
