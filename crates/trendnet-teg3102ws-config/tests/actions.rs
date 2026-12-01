//! Flash, restarts, tests, password and address, against a fake switch.

mod support;

use std::future::pending;
use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::json;
use support::{FakeSwitch, OTHER_SWITCH_MAC, PASSWORD, SECOND_ADDRESS, USER};
use trendnet_teg3102ws_config::actions::{AddressChange, PingSummary};
use trendnet_teg3102ws_config::{
    Aftermath, Change, Consent, Error, Login, Password, PortId, Store, Switch, Timing,
};

fn port(number: u8) -> PortId {
    PortId::Physical(number)
}

async fn set(switch: &mut Switch, target: &str, assignment: &str) {
    let changes = Change::parse(target, &[assignment]).unwrap();
    let plan = switch.plan(&changes, Consent::default()).await.unwrap();
    switch.apply(&plan, pending(), |_| {}).await.unwrap();
}

#[tokio::test]
async fn saving_is_a_step_of_its_own() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    set(&mut switch, "system", "systemContact=x").await;
    let status = switch.flash_status().await.unwrap();
    assert_eq!(status.unsaved.unwrap().len(), 1);
    assert_eq!(status.since_saved, None);

    let saved = switch.save_to_flash(false).await.unwrap();
    assert_eq!((saved.differences, saved.flash_changed), (None, None));
    {
        let state = fake.state();
        assert_eq!(state.running, state.saved);
        assert_eq!(state.change_lines()[1..], ["POST /api/system/save"]);
    }
    let status = switch.flash_status().await.unwrap();
    assert_eq!(status.unsaved, None);
    assert!(status.since_saved.unwrap().is_empty());

    // What others change is also noticed.
    fake.state()
        .set("/system/settings", "", "systemLocation", json!("y"));
    let status = switch.flash_status().await.unwrap();
    assert_eq!(status.unsaved, None);
    assert_eq!(status.since_saved.unwrap().settings.len(), 1);
    let saved = switch.save_to_flash(false).await.unwrap();
    assert_eq!(saved.differences.unwrap().settings.len(), 1);
}

#[tokio::test]
async fn whether_the_flash_changed_can_be_checked() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let saved = switch.save_to_flash(true).await.unwrap();
    assert_eq!(saved.flash_changed, Some(false));
    set(&mut switch, "system", "systemContact=x").await;
    let saved = switch.save_to_flash(true).await.unwrap();
    assert_eq!(saved.flash_changed, Some(true));
    // The bytes differ each time, and the settings do not.
    let one = switch.backup().await.unwrap();
    let other = switch.backup().await.unwrap();
    assert_ne!(one, other);
    assert_eq!(Switch::same_backup(&one, &other), Some(true));
}

#[tokio::test]
async fn a_flash_that_is_not_understood_is_not_called_changed() {
    let fake = FakeSwitch::start().await;
    fake.state().strange_backups = true;
    let mut switch = fake.client();
    let error = switch.save_to_flash(true).await.unwrap_err();
    assert!(matches!(error, Error::NotChecked { .. }), "{error}");
    assert_eq!(fake.state().saves, 1);
}

#[tokio::test]
async fn a_refused_save_is_an_error_and_remembered_as_one() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    set(&mut switch, "system", "systemContact=x").await;
    fake.state().refuses.insert("/system/save".to_owned(), 2201);
    let error = switch.save_to_flash(false).await.unwrap_err();
    assert!(
        error.to_string().contains("could not be saved to flash"),
        "{error}"
    );
    assert!(switch.unsaved().await.unwrap().is_some());
}

/// The flash has the change, whether that was heard or not. A power cycle does not undo it any more.
#[tokio::test]
async fn a_save_whose_answer_gets_lost_is_in_doubt() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    set(&mut switch, "igmp", "enable=on").await;
    fake.state().loses_answers = 1;
    let error = switch.save_to_flash(false).await.unwrap_err();
    let Error::NotChecked { what, .. } = &error else {
        panic!("{error}");
    };
    assert!(what.contains("may be saved"), "{what}");
    assert_eq!(fake.state().saves, 1);
    let status = switch.flash_status().await.unwrap();
    assert!(status.save_in_doubt_unix_time.is_some());
    assert!(status.unsaved.is_some());
    // Once more, the flash does not change, as it was saved the first time.
    let saved = switch.save_to_flash(true).await.unwrap();
    assert_eq!(saved.flash_changed, Some(false));
    let status = switch.flash_status().await.unwrap();
    assert_eq!(
        (status.save_in_doubt_unix_time, status.unsaved),
        (None, None)
    );
}

/// The switch is known to say success about things that it ignores.
#[tokio::test]
async fn a_save_that_is_ignored_is_noticed_by_comparing() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    set(&mut switch, "igmp", "enable=on").await;
    fake.state().lies.insert("/system/save".to_owned());
    let error = switch.save_to_flash(true).await.unwrap_err();
    assert!(matches!(error, Error::NotSaved), "{error}");
    assert!(switch.unsaved().await.unwrap().is_some());
    fake.state().lies.clear();
    let saved = switch.save_to_flash(true).await.unwrap();
    assert_eq!(saved.flash_changed, Some(true));
    assert_eq!(switch.unsaved().await.unwrap(), None);
    // With nothing to save, nothing has to change.
    let saved = switch.save_to_flash(true).await.unwrap();
    assert_eq!(saved.flash_changed, Some(false));
}

/// What a program leaves that is killed after the first of two ports.
async fn half_made(fake: &FakeSwitch, directory: &std::path::Path) {
    let mut switch = fake.client_in(directory);
    let changes = Change::parse("eee.5-6", &["enable=on"]).unwrap();
    let plan = switch.plan(&changes, Consent::default()).await.unwrap();
    let reached = std::cell::Cell::new(false);
    let run = switch.apply(&plan, pending(), |text| {
        if text == "changing eee.6" {
            reached.set(true);
        }
    });
    let mut run = std::pin::pin!(run);
    while !reached.get() {
        tokio::select! {
            biased;
            result = &mut run => panic!("{result:?}"),
            () = tokio::time::sleep(Duration::from_micros(100)) => {}
        }
    }
    // Dropped here, so that nothing is put back.
}

#[tokio::test]
async fn a_change_that_was_not_finished_is_not_made_permanent() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    half_made(&fake, directory.path()).await;
    assert_eq!(fake.state().get("/ports/eee", "5", "enable"), true);
    let mut switch = fake.client_in(directory.path());
    let status = switch.flash_status().await.unwrap();
    let unfinished = status.unfinished.unwrap();
    assert!(!unfinished.running);
    assert_eq!(
        unfinished.changes.list(),
        ["eee.5.enable: false -> true", "eee.6.enable: false -> true"]
    );
    let error = switch.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::Unfinished { .. }), "{error}");
    let changes = Change::parse("system", &["systemContact=x"]).unwrap();
    let plan = switch.plan(&changes, Consent::default()).await.unwrap();
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Unfinished { .. }), "{error}");
    assert!(error.to_string().contains("eee.5.enable"), "{error}");
    assert_eq!(fake.state().saves, 0);

    // The second request may be on its way still.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (changes, impossible) = unfinished.changes.undo();
    assert!(impossible.is_empty());
    let plan = switch.plan(&changes, Consent::default()).await.unwrap();
    switch
        .apply(&plan.finishing(), pending(), |_| {})
        .await
        .unwrap();
    assert_eq!(switch.unfinished().await.unwrap(), None);
    assert_eq!(switch.unsaved().await.unwrap(), None);
    {
        let state = fake.state();
        assert_eq!(state.running, state.saved);
    }
    switch.save_to_flash(false).await.unwrap();
}

#[tokio::test]
async fn a_change_that_was_not_finished_can_be_accepted() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    half_made(&fake, directory.path()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut switch = fake.client_in(directory.path());
    // As if the second request had not been sent.
    fake.state().set("/ports/eee", "6", "enable", json!(false));
    switch.accept_unfinished().await.unwrap();
    assert_eq!(switch.unfinished().await.unwrap(), None);
    // What was made is not saved.
    assert_eq!(
        switch.unsaved().await.unwrap().unwrap().list(),
        ["eee.5.enable: false -> true"]
    );
}

#[tokio::test]
async fn a_restart_ends_a_change_that_was_not_finished() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    half_made(&fake, directory.path()).await;
    let mut switch = fake.client_in(directory.path());
    switch.restart(|_| {}).await.unwrap();
    assert_eq!(switch.unfinished().await.unwrap(), None);
    // Also one by somebody else.
    half_made(&fake, directory.path()).await;
    fake.state().power_cycle();
    let store = Store::open(directory.path(), "switch").unwrap();
    store
        .update(|memory| memory.unfinished.as_mut().unwrap().unix_time -= 120)
        .unwrap();
    assert_eq!(switch.unfinished().await.unwrap(), None);
    switch.save_to_flash(false).await.unwrap();
}

#[tokio::test]
async fn backups_are_downloaded_from_the_switch() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    // The path has two slashes when it is put together like on the web page.
    let contents = switch.backup().await.unwrap();
    assert!(String::from_utf8(contents).unwrap().contains(PASSWORD));
    let state = fake.state();
    let last = state.received.last().unwrap();
    assert_eq!(last.line(), "GET /tmp/Config.conf");
    assert!(last.token.is_some());
}

#[tokio::test]
async fn unsaved_changes_are_gone_after_a_power_cycle() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    set(&mut switch, "system", "systemContact=x").await;
    assert!(switch.unsaved().await.unwrap().is_some());
    fake.state().power_cycle();
    // The clocks may be a minute apart.
    let store = Store::open(directory.path(), "switch").unwrap();
    store
        .update(|memory| memory.unsaved.as_mut().unwrap().unix_time -= 120)
        .unwrap();
    assert_eq!(switch.unsaved().await.unwrap(), None);
    assert_eq!(store.load().unwrap().unsaved, None);
}

#[tokio::test]
async fn a_restart_restarts_and_nothing_else() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    set(&mut switch, "system", "systemContact=x").await;
    let mut said = Vec::new();
    switch
        .restart(|text| said.push(text.to_owned()))
        .await
        .unwrap();
    assert!(said[0].starts_with("restarting switch"), "{said:?}");
    assert_eq!(
        said[1..],
        ["the switch took the request", "the switch went down"]
    );
    {
        let state = fake.state();
        assert!(!state.erased);
        assert_eq!(
            state.change_lines()[1..],
            [r#"POST /api/system/reboot {"factoryReset":false}"#]
        );
        // What was not saved is lost, and that is known.
        assert_eq!(state.running, state.saved);
    }
    assert_eq!(switch.unsaved().await.unwrap(), None);
    // The client goes on.
    switch.ports().await.unwrap();
}

#[tokio::test]
async fn a_restart_between_two_looks_is_noticed() {
    let fake = FakeSwitch::start().await;
    fake.state().restart_looks = 0;
    let mut switch = fake.client();
    switch.restart(|_| {}).await.unwrap();
}

/// The uptime is 0 before as well as after it.
#[tokio::test]
async fn a_restart_right_after_another_one_is_noticed() {
    let fake = FakeSwitch::start().await;
    fake.state().power_cycle();
    let mut switch = fake.client();
    for _ in 0..2 {
        switch.restart(|_| {}).await.unwrap();
    }
}

#[tokio::test]
async fn a_restart_is_not_asked_for_twice() {
    let fake = FakeSwitch::start().await;
    fake.state().unauthorized_changes = 1;
    let mut switch = fake.client();
    switch.restart(|_| {}).await.unwrap();
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn a_restart_whose_answer_gets_lost_is_noticed() {
    let fake = FakeSwitch::start().await;
    fake.state().loses_answers = 1;
    let mut switch = fake.client();
    switch.restart(|_| {}).await.unwrap();
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn a_restart_that_does_not_happen_is_an_error() {
    let fake = FakeSwitch::start().await;
    fake.state().restarts = false;
    let mut switch = fake.client();
    let error = switch.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::TimedOut { .. }), "{error}");
    fake.state()
        .refuses
        .insert("/system/reboot".to_owned(), 700);
    let error = switch.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Api { code: 700, .. }), "{error}");
    assert!(!fake.state().erased);
}

#[tokio::test]
async fn the_switch_can_ping_and_trace() {
    let fake = FakeSwitch::start().await;
    // Not a change, so a client that may only read can do it.
    let mut switch = fake.reader();
    let output = switch.ping("192.0.2.9").await.unwrap();
    let summary = PingSummary::parse(&output).unwrap();
    assert_eq!((summary.sent, summary.received), (4, 4));
    assert!(
        switch
            .trace("host.example")
            .await
            .unwrap()
            .contains("192.0.2.1")
    );
    let received = fake.state().received.len();
    assert!(switch.ping("not a host").await.is_err());
    let state = fake.state();
    assert_eq!(state.received.len(), received);
    let pings: Vec<_> = state
        .received
        .iter()
        .filter(|request| request.path.contains("diagnostic"))
        .map(|request| format!("{} {}", request.line(), request.body))
        .collect();
    assert_eq!(
        pings,
        [
            r#"POST /api/diagnostic/ping {"IPAddress":"192.0.2.9","count":4,"interval":1,"size":56}"#,
            r#"POST /api/diagnostic/trace_route {"IPAddress":"host.example","maxHop":15}"#,
        ]
    );
}

#[tokio::test]
async fn cables_are_tested_once() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let test = switch.cable_test(port(3), false).await.unwrap();
    assert_eq!(test.pairs[2].status.as_deref(), Some("Open"));
    assert_eq!(test.pairs[2].meters, Some(4));
    assert_eq!(
        fake.state().change_lines(),
        ["GET /api/ports/cablediag_extended/3"]
    );
}

#[tokio::test]
async fn cables_that_cannot_be_tested_are_left_alone() {
    let fake = FakeSwitch::start().await;
    fake.state()
        .set("/ports", "2", "linkSpeedConf", json!("100M_F"));
    let mut switch = fake.client();
    for (number, text) in [(9, "for fiber"), (2, "100 Mbps"), (11, "no cable")] {
        let error = switch.cable_test(port(number), true).await.unwrap_err();
        assert!(error.to_string().contains(text), "{error}");
    }
    let error = switch.cable_test(PortId::Trunk(1), true).await.unwrap_err();
    assert!(error.to_string().contains("no cable"), "{error}");
    let error = switch.cable_test(port(8), false).await.unwrap_err();
    assert!(matches!(error, Error::OwnPort { .. }), "{error}");
    assert!(fake.state().changes().is_empty());
    switch.cable_test(port(8), true).await.unwrap();
}

#[tokio::test]
async fn failed_cable_tests_are_errors() {
    let fake = FakeSwitch::start().await;
    fake.state().job_error = Some(1202);
    let mut switch = fake.client();
    let error = switch.cable_test(port(3), false).await.unwrap_err();
    assert!(error.to_string().contains("cable test failed"), "{error}");
    fake.state().job_error = None;
    fake.state().job_polls = 100_000;
    let error = switch.cable_test(port(3), false).await.unwrap_err();
    assert!(matches!(error, Error::TimedOut { .. }), "{error}");
}

/// A real switch did that.
#[tokio::test]
async fn a_cable_test_that_crashes_the_switch_is_noticed() {
    let fake = FakeSwitch::start().await;
    fake.state().cable_test_crashes = true;
    let mut switch = fake.client();
    let error = switch.cable_test(port(3), false).await.unwrap_err();
    assert!(matches!(error, Error::Restarted { .. }), "{error}");
    assert!(
        error
            .to_string()
            .contains("restarted during the cable test"),
        "{error}"
    );
    assert_eq!(
        fake.state().change_lines(),
        ["GET /api/ports/cablediag_extended/3"]
    );
}

#[tokio::test]
async fn counters_are_cleared_port_by_port() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let ports = [port(2), PortId::Trunk(1)].into();
    switch.clear_counters(&ports).await.unwrap();
    assert_eq!(
        fake.state().change_lines(),
        [
            "POST /api/ports/statistics/2",
            "POST /api/ports/statistics/53"
        ]
    );
    let error = switch.clear_counters(&[port(40)].into()).await.unwrap_err();
    assert!(matches!(error, Error::NoSuchPort { .. }), "{error}");
    fake.state().lies.insert("/ports/statistics/3".to_owned());
    let error = switch.clear_counters(&[port(3)].into()).await.unwrap_err();
    assert!(error.to_string().contains("did not clear"), "{error}");
}

const NEW: &str = "made-up-pass-2";

#[tokio::test]
async fn the_password_is_changed_and_checked() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    switch.change_password(&Password::new(NEW)).await.unwrap();
    {
        let state = fake.state();
        assert_eq!(state.password, NEW);
        assert_eq!(
            state.change_lines(),
            [format!(
                r#"PATCH /api/system/settings/account [{{"password":"{NEW}","privilegeType":"Admin","userName":"admin"}}]"#
            )]
        );
        assert_eq!(state.saves, 0);
    }
    // The client goes on with the new one, also after its session ended.
    fake.state().expire_sessions();
    switch.ports().await.unwrap();
    let unsaved = switch.unsaved().await.unwrap().unwrap();
    assert_eq!(unsaved.list(), ["the password"]);
}

#[tokio::test]
async fn a_password_that_is_not_changed_is_told() {
    let fake = FakeSwitch::start().await;
    fake.state().takes_password = false;
    let mut switch = fake.client();
    let error = switch
        .change_password(&Password::new(NEW))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("old one still works"), "{error}");
    fake.state()
        .refuses
        .insert("/system/settings/account".to_owned(), 5625);
    let error = switch
        .change_password(&Password::new(NEW))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("does not allow this password"),
        "{error}"
    );
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged));
    // One wrong try each time, and a right one after it, so that logins are not locked.
    assert!(!fake.state().locked);
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("made-up"), "{text}");
    }
    // The client goes on with the old one.
    fake.state().expire_sessions();
    switch.ports().await.unwrap();
}

#[tokio::test]
async fn a_password_whose_change_is_not_answered_is_checked_as_well() {
    let fake = FakeSwitch::start().await;
    fake.state().loses_answers = 1;
    let mut switch = fake.client();
    switch.change_password(&Password::new(NEW)).await.unwrap();
    assert_eq!(fake.state().password, NEW);
}

/// The old password must not be tried again, and the change must not be sent again.
#[tokio::test]
async fn a_password_whose_change_ends_the_session_is_checked() {
    let fake = FakeSwitch::start().await;
    fake.state().unauthorized_changes = 1;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    switch.change_password(&Password::new(NEW)).await.unwrap();
    let state = fake.state();
    assert_eq!(state.password, NEW);
    assert_eq!((state.changes().len(), state.logins), (1, 2));
    let store = Store::open(directory.path(), "switch").unwrap();
    assert_eq!(store.load().unwrap().rejected, None);
}

/// Wrong passwords may be answered without an error code.
#[tokio::test]
async fn a_password_that_is_not_changed_is_told_without_error_codes() {
    let fake = FakeSwitch::start().await;
    fake.state().takes_password = false;
    let mut switch = fake.client();
    switch.ports().await.unwrap();
    fake.state().login_answers = [(401, None)].into();
    let error = switch
        .change_password(&Password::new(NEW))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("old one still works"), "{error}");
}

#[tokio::test]
async fn a_password_that_cannot_be_checked_is_told() {
    let fake = FakeSwitch::start().await;
    fake.state().locks_after_change = true;
    let mut switch = fake.client();
    let error = switch
        .change_password(&Password::new(NEW))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Keep both"), "{error}");
}

#[tokio::test]
async fn unusable_passwords_are_not_sent() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    for bad in ["abc", "password", "with space"] {
        assert!(switch.change_password(&Password::new(bad)).await.is_err());
    }
    assert!(fake.state().received.is_empty());
}

fn second() -> AddressChange {
    AddressChange {
        ip: SECOND_ADDRESS,
        prefix: 8,
        gateway: None,
    }
}

#[tokio::test]
async fn the_address_is_changed_and_the_switch_is_found_there() {
    for answers in [false, true] {
        let fake = FakeSwitch::start().await;
        fake.state().answers_move = answers;
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        let plan = switch.plan_address(&second()).await.unwrap();
        assert_eq!(plan.len(), 1);
        assert!(fake.state().changes().is_empty());
        let mut moved = switch.change_address(&second(), |_| {}).await.unwrap();
        assert!(moved.route().to_string().starts_with("127.0.0.2:"));
        moved.ports().await.unwrap();
        assert_eq!(
            fake.state().change_lines(),
            [
                r#"PATCH /api/system/settings/mgmtinterface {"IP":"127.0.0.2","configuration":"static","defaultGateway":"0.0.0.0","dns1IP":"0.0.0.0","dns2IP":"0.0.0.0","submask":"255.0.0.0","vlanID":1}"#
            ]
        );
        assert_eq!(fake.state().saves, 0);
        let store = Store::open(directory.path(), "switch").unwrap();
        assert!(store.load().unwrap().unsaved.is_some());
    }
}

#[tokio::test]
async fn a_refused_address_is_told() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let refused = AddressChange {
        ip: Ipv4Addr::new(127, 0, 0, 66),
        ..second()
    };
    let error = switch
        .change_address(&refused, |_| {})
        .await
        .map(drop)
        .unwrap_err();
    assert!(
        matches!(error, Error::Rejected { code: 325, .. }),
        "{error}"
    );
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged));
}

#[tokio::test]
async fn an_ignored_address_is_told() {
    let fake = FakeSwitch::start().await;
    fake.state().moves = false;
    let mut switch = fake.client();
    let error = switch
        .change_address(&second(), |_| {})
        .await
        .map(drop)
        .unwrap_err();
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged), "{error}");
}

/// Only the mask changes, so that the switch answers at once in any case.
fn other_mask() -> AddressChange {
    AddressChange {
        ip: Ipv4Addr::LOCALHOST,
        prefix: 9,
        gateway: None,
    }
}

/// A client with an address of its own, so that the switch can stay at its.
fn neighbor(fake: &FakeSwitch, directory: &std::path::Path) -> Switch {
    let route = trendnet_teg3102ws_config::Route::new(&fake.host())
        .unwrap()
        .via("lo", Some((Ipv4Addr::new(127, 0, 0, 9), 8)))
        .unwrap();
    let login = Some(FakeSwitch::login());
    Switch::with_timing("switch", route, login, Timing::for_tests())
        .unwrap()
        .with_store(Store::open(directory, "switch").unwrap())
        .allow_changes()
}

#[tokio::test]
async fn an_ignored_mask_is_told() {
    let fake = FakeSwitch::start().await;
    fake.state().moves = false;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = neighbor(&fake, directory.path());
    let error = switch
        .change_address(&other_mask(), |_| {})
        .await
        .map(drop)
        .unwrap_err();
    assert!(matches!(error, Error::NotApplied { .. }), "{error}");
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged), "{error}");
    assert_eq!(switch.unsaved().await.unwrap(), None);
}

#[tokio::test]
async fn a_mask_that_takes_a_moment_is_waited_for() {
    let fake = FakeSwitch::start().await;
    fake.state().move_time = Duration::from_millis(150);
    let directory = tempfile::tempdir().unwrap();
    let mut switch = neighbor(&fake, directory.path());
    switch.change_address(&other_mask(), |_| {}).await.unwrap();
    assert_eq!(
        switch.unsaved().await.unwrap().unwrap().list(),
        [r#"management.submask: "255.0.0.0" -> "255.128.0.0""#]
    );
}

#[tokio::test]
async fn another_device_at_the_new_address_is_not_mistaken_for_the_switch() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    // Somebody has the address already.
    let address = (SECOND_ADDRESS, fake.address().port());
    let other = tokio::net::TcpListener::bind(address).await.unwrap();
    let error = switch
        .change_address(&second(), |_| {})
        .await
        .map(drop)
        .unwrap_err();
    assert!(error.to_string().contains("another device"), "{error}");
    assert!(fake.state().changes().is_empty());
    drop(other);
    // Another switch answers there afterwards.
    let error = switch
        .change_address(&second(), |text| {
            if text.starts_with("looking") {
                fake.state().mac = OTHER_SWITCH_MAC.to_owned();
            }
        })
        .await
        .map(drop)
        .unwrap_err();
    assert!(matches!(error, Error::NotChecked { .. }), "{error}");
    assert!(error.to_string().contains("power cycle"), "{error}");
}

#[tokio::test]
async fn addresses_that_would_cut_this_computer_off_are_refused() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let change = |ip: [u8; 4], prefix: u8, gateway: Option<[u8; 4]>| AddressChange {
        ip: ip.into(),
        prefix,
        gateway: gateway.map(Ipv4Addr::from),
    };
    for bad in [
        change([192, 0, 2, 9], 24, None),
        change([127, 0, 1, 2], 24, None),
        change([8, 8, 8, 8], 8, None),
        change([127, 0, 0, 0], 8, None),
        change([127, 255, 255, 255], 8, None),
        change([127, 0, 0, 1], 8, None),
        change([127, 0, 0, 2], 32, None),
        change([127, 0, 0, 2], 0, None),
        change([127, 0, 0, 2], 8, Some([192, 0, 2, 1])),
    ] {
        let result = switch.change_address(&bad, |_| {}).await;
        assert!(result.is_err(), "{bad:?}");
    }
    assert!(fake.state().received.is_empty());
    // Without the address of the adapter, nothing can be told.
    let route = trendnet_teg3102ws_config::Route::new(&fake.host()).unwrap();
    let login = Login {
        user: USER.to_owned(),
        password: Password::new(PASSWORD),
    };
    let mut blind = Switch::with_timing("switch", route, Some(login), Timing::for_tests())
        .unwrap()
        .allow_changes();
    assert!(blind.change_address(&second(), |_| {}).await.is_err());
    assert!(fake.state().received.is_empty());
}
