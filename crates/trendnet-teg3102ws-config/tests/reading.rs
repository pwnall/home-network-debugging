//! Sessions and reading, against a fake switch.

mod support;

use std::time::{Duration, Instant};

use serde_json::json;
use support::{
    CHECK_CODE, COMMUNITY, FakeSwitch, OTHER_SWITCH_MAC, PASSWORD, SERIAL, SWITCH_MAC, nest_mac,
};
use trendnet_teg3102ws_config::health::{Severity, judge};
use trendnet_teg3102ws_config::monitor::Interval;
use trendnet_teg3102ws_config::status::{LogKind, Wide};
use trendnet_teg3102ws_config::{Area, Error, Login, Password, PortId, Store, Switch, Timing};

fn port(number: u8) -> PortId {
    PortId::Physical(number)
}

#[tokio::test]
async fn one_login_is_enough_and_every_request_has_the_token() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    switch.system().await.unwrap();
    switch.ports().await.unwrap();
    let state = fake.state();
    assert_eq!(state.logins, 1);
    let lines: Vec<_> = state
        .received
        .iter()
        .map(|request| request.line())
        .collect();
    assert_eq!(
        lines,
        [
            "GET /static/js/module_name.js",
            "PATCH /api/system/login",
            "GET /api/system/status",
            "GET /api/ports",
        ]
    );
    // The password goes nowhere else, and the token to no one who did not give it.
    assert_eq!(state.received[0].token, None);
    assert_eq!(state.received[1].token, None);
    let token = Some("made-up-token-1".to_owned());
    assert!(
        state.received[2..]
            .iter()
            .all(|request| request.token == token)
    );
}

#[tokio::test]
async fn everything_is_read() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    let identity = switch.identity().await.unwrap();
    assert_eq!(identity.mac.unwrap().to_string(), SWITCH_MAC);
    assert!(identity.to_string().contains("fake-switch"), "{identity}");
    assert!(identity.to_string().contains("through lo"), "{identity}");

    let ports = switch.ports().await.unwrap();
    assert_eq!(ports.len(), 18);
    assert_eq!((ports[0].up, ports[0].mbps), (Some(true), Some(1000)));
    assert_eq!(ports[8].mbps, Some(10_000));
    assert_eq!(switch.counters().await.unwrap().len(), 18);
    let macs = switch.mac_table().await.unwrap();
    assert!(macs[0].mac.unwrap().is_google());
    assert_eq!(switch.own_port().await.unwrap(), Some(port(8)));

    let tree = switch.spanning_tree().await.unwrap();
    assert_eq!((tree.enabled, tree.priority), (Some(true), Some(4096)));
    assert!(switch.stp_ports().await.unwrap()[0].is_designated());
    assert_eq!(switch.loops().await.unwrap()[0].is_normal(), Some(true));
    let modules = switch.sfps().await.unwrap();
    assert_eq!(modules[&port(9)].as_ref().unwrap().rx_dbm, Some(-3.0));
    assert_eq!(modules[&port(10)], None);
    assert_eq!(switch.igmp().await.unwrap().vlans[0].groups.len(), 1);
    let neighbors = switch.lldp_neighbors().await.unwrap();
    assert_eq!(neighbors[0].chassis.as_deref(), Some(OTHER_SWITCH_MAC));
    assert_eq!(switch.log(LogKind::Ram).await.unwrap().len(), 2);
    assert_eq!(switch.log(LogKind::Flash).await.unwrap().len(), 2);
    assert_eq!(switch.load().await.unwrap().cpu_idle_percent, Some(95.72));
    assert_eq!(switch.board().await.unwrap().has_sensor(), Some(false));
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn areas_that_are_not_there_are_told_apart_from_errors() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    for (area, code) in [(Area::Cist, 6004), (Area::Gvrp, 1)] {
        let error = switch.read(area).await.unwrap_err();
        assert!(
            matches!(error, Error::Unavailable { code: found, .. } if found == code),
            "{error}"
        );
    }
    fake.state().set("/stp", "", "protocol", json!("mstp"));
    // Names that are not the expected ones are no reason to show nothing.
    fake.state().odd_names.insert("/acl/ports".to_owned());
    let shown = switch.read(Area::AclPorts).await.unwrap();
    assert_eq!(shown["otherName"][0]["portNo"], 1);
    // The other list of ports is read then.
    assert_eq!(switch.stp_ports().await.unwrap().len(), 18);
    let error = switch.settings(Area::Rstp).await.unwrap_err();
    assert!(error.to_string().contains("MSTP mode"), "{error}");
    fake.state().set("/stp", "", "enable", json!(false));
    let error = switch.stp_ports().await.unwrap_err();
    assert!(error.to_string().contains("turned off"), "{error}");
}

#[tokio::test]
async fn refusals_are_understood_whatever_their_status() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    for status in [200, 400, 401, 403, 404, 500] {
        fake.state().refusal_status = status;
        let error = switch.read(Area::Gvrp).await.unwrap_err();
        assert!(
            matches!(error, Error::Unavailable { .. }),
            "{status}: {error}"
        );
    }
}

#[tokio::test]
async fn snapshots_have_all_settings_and_no_secrets() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    let snapshot = switch.snapshot().await.unwrap();
    for area in [
        "system",
        "ports",
        "eee",
        "stp",
        "rstp",
        "vlans",
        "lag",
        "management",
        "snmp",
    ] {
        assert!(snapshot.areas.contains_key(area), "{area}");
    }
    for area in ["cist", "gvrp", "mld"] {
        assert!(snapshot.missing.contains_key(area), "{area}");
    }
    assert!(snapshot.failed.is_empty(), "{:?}", snapshot.failed);
    // Names of entries in one list are values in another.
    assert_eq!(snapshot.areas["qos-cos"]["3.queueID"], 4);
    assert_eq!(snapshot.areas["qos-dscp"].len(), 64);
    assert_eq!(
        snapshot.areas["routes"]["0.0.0.0/0.0.0.0.gatewayIP"],
        "192.0.2.1"
    );
    assert_eq!(snapshot.areas["routes"].len(), 6);
    assert_eq!(snapshot.mac.unwrap().to_string(), SWITCH_MAC);
    let text = serde_json::to_string(&snapshot).unwrap();
    for secret in [
        SERIAL,
        CHECK_CODE,
        COMMUNITY,
        PASSWORD,
        "linkSpeed\"",
        "manualTime",
    ] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
    // What this user may not see is left out.
    fake.state().forbids.insert("/customize_vlan".to_owned());
    let less = switch.snapshot().await.unwrap();
    assert!(less.failed["vlans"].contains("does not let this user"));
    fake.state().forbids.clear();
    // And what has another name than expected. Both can be told when comparing.
    fake.state().odd_names.insert("/lag".to_owned());
    let odd = switch.snapshot().await.unwrap();
    assert!(odd.failed["lag"].contains("it has no lagConfs"));
    let lost = snapshot.compare(&odd);
    assert!(lost.settings.is_empty() && !lost.is_empty());
    assert!(lost.only_first["lag"].contains("lagConfs"), "{lost:?}");
    fake.state().odd_names.clear();
    // Looking at it again shows the same, although the counters moved.
    let again = switch.snapshot().await.unwrap();
    assert!(snapshot.compare(&again).is_empty());
}

#[tokio::test]
async fn shown_areas_and_captures_have_no_secrets() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    let status = switch.read(Area::Status).await.unwrap();
    let snmp = switch.read(Area::Snmp).await.unwrap();
    let (code, captured) = switch.capture(Area::Status).await.unwrap();
    assert_eq!(code, 200);
    assert_eq!(captured["restful_res"]["errCode"], 0);
    let (code, refused) = switch.capture(Area::Gvrp).await.unwrap();
    assert_eq!(
        (code, refused["restful_res"]["errCode"].as_i64()),
        (400, Some(1))
    );
    let text = format!("{status} {snmp} {captured}");
    for secret in [SERIAL, CHECK_CODE, COMMUNITY] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[tokio::test]
async fn sessions_that_ended_are_replaced_once() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    switch.ports().await.unwrap();
    fake.state().expire_sessions();
    switch.ports().await.unwrap();
    assert_eq!((fake.state().logins, switch.logins()), (2, 2));
    // Sessions that do not last at all are not an endless loop.
    fake.state().timeout = json!(0);
    let before = fake.state().logins;
    for _ in 0..3 {
        fake.state().expire_sessions();
        switch.ports().await.unwrap();
    }
    assert_eq!(fake.state().logins, before + 3);
}

#[tokio::test]
async fn sessions_are_extended_while_they_are_used() {
    let fake = FakeSwitch::start().await;
    fake.state().timeout = json!(1);
    let mut switch = fake.reader();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2500) {
        switch.system().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let state = fake.state();
    assert_eq!(state.logins, 1);
    let refreshes: Vec<_> = state
        .received
        .iter()
        .filter(|request| request.path == "/api/token_refresh")
        .collect();
    assert!((2..10).contains(&refreshes.len()), "{refreshes:?}");
    assert_eq!(refreshes[0].body, json!({"user": "admin"}));
}

#[tokio::test]
async fn endless_sessions_are_not_extended() {
    let fake = FakeSwitch::start().await;
    fake.state().timeout = json!(0);
    let mut switch = fake.reader();
    for _ in 0..5 {
        switch.system().await.unwrap();
    }
    assert_eq!(fake.state().logins, 1);
    let state = fake.state();
    assert!(
        !state
            .received
            .iter()
            .any(|request| request.path.contains("refresh"))
    );
}

fn with_password(fake: &FakeSwitch, password: &str) -> Switch {
    let login = Login {
        user: "admin".to_owned(),
        password: Password::new(password),
    };
    Switch::with_timing("switch", fake.route(), Some(login), Timing::for_tests()).unwrap()
}

#[tokio::test]
async fn wrong_passwords_are_tried_once() {
    for status in [200, 400, 401, 403] {
        let fake = FakeSwitch::start().await;
        fake.state().wrong_password_status = status;
        let directory = tempfile::tempdir().unwrap();
        let store = || Store::open(directory.path(), "switch").unwrap();
        let mut switch = with_password(&fake, "made-up-wrong").with_store(store());
        for earlier in [false, true, true] {
            let error = switch.ports().await.unwrap_err();
            assert!(
                matches!(error, Error::PasswordRejected { earlier: found } if found == earlier),
                "{status}: {error}"
            );
            assert!(!error.chain().contains("made-up"), "{error}");
        }
        // Also by the next run.
        let mut next = with_password(&fake, "made-up-wrong").with_store(store());
        assert!(next.ports().await.is_err());
        assert_eq!(fake.state().logins, 1, "{status}");
        // Until somebody asks for it.
        next.forget_rejection().unwrap();
        assert!(next.ports().await.is_err());
        assert_eq!(fake.state().logins, 2);
        // Another password is another matter, and forgets about it.
        let mut right = with_password(&fake, PASSWORD).with_store(store());
        right.ports().await.unwrap();
        assert_eq!(store().load().unwrap().rejected, None);
    }
}

/// A bare status can be about something else, but five wrong passwords lock all logins.
#[tokio::test]
async fn logins_that_fail_without_a_reason_are_tried_three_times() {
    for answer in [(401, None), (403, None), (400, Some(2607))] {
        let fake = FakeSwitch::start().await;
        fake.state().login_answers = [answer; 10].into();
        let directory = tempfile::tempdir().unwrap();
        // Each is another run of the tool.
        for run in 0..6 {
            let mut switch = fake.client_in(directory.path());
            let error = switch.ports().await.unwrap_err();
            let rejected = matches!(error, Error::PasswordRejected { .. });
            let refused = matches!(error, Error::LoginRefused { .. });
            assert!(rejected == (run >= 2) && refused == (run < 2), "{error}");
        }
        assert_eq!(fake.state().logins, 3);
        // It was not about the password.
        fake.state().login_answers.clear();
        let mut switch = fake.client_in(directory.path());
        switch.forget_rejection().unwrap();
        switch.ports().await.unwrap();
        let store = Store::open(directory.path(), "switch").unwrap();
        assert_eq!(store.load().unwrap().doubted, None);
    }
}

#[tokio::test]
async fn logins_that_fail_without_a_reason_are_not_tried_again_at_once() {
    let fake = FakeSwitch::start().await;
    fake.state().login_answers = [(403, None)].into();
    let mut switch = fake.reader();
    for _ in 0..3 {
        let error = switch.ports().await.unwrap_err();
        assert!(matches!(error, Error::LoginRefused { .. }), "{error}");
    }
    assert_eq!(fake.state().logins, 1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    switch.ports().await.unwrap();
    assert_eq!(fake.state().logins, 2);
}

/// These say nothing about the password. But nobody knows whether the switch counts them.
#[tokio::test]
async fn logins_without_an_answer_are_not_tried_again_at_once() {
    for status in [500, 503, 200] {
        let fake = FakeSwitch::start().await;
        fake.state().login_answers = [(status, None); 5].into();
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        // It never makes the password a wrong one.
        for logins in 1..=5 {
            for _ in 0..3 {
                let error = switch.ports().await.unwrap_err();
                assert!(error.is_temporary(), "{error}");
            }
            assert_eq!(fake.state().logins, logins);
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        switch.ports().await.unwrap();
        let store = Store::open(directory.path(), "switch").unwrap();
        let memory = store.load().unwrap();
        assert_eq!((memory.rejected, memory.doubted), (None, None));
    }
}

#[tokio::test]
async fn locked_logins_are_left_alone() {
    let fake = FakeSwitch::start().await;
    fake.state().locked = true;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    for _ in 0..3 {
        let error = switch.ports().await.unwrap_err();
        assert!(matches!(error, Error::LockedOut), "{error}");
    }
    let mut next = fake.client_in(directory.path());
    assert!(next.ports().await.is_err());
    assert_eq!(fake.state().logins, 1);
    // Also without a memory.
    let mut bare = fake.reader();
    for _ in 0..3 {
        assert!(matches!(bare.ports().await, Err(Error::LockedOut)));
    }
    assert_eq!(fake.state().logins, 2);
    // The password may well be right.
    fake.state().locked = false;
    next.forget_rejection().unwrap();
    next.ports().await.unwrap();
}

#[tokio::test]
async fn the_password_only_goes_to_a_switch_of_this_model() {
    let fake = FakeSwitch::start().await;
    for file in [
        Some("{'modelName':'TPE-3102WS'}"),
        Some("{'other':'x'}"),
        Some("<!doctype html>"),
        None,
    ] {
        fake.state().model_file = file.map(str::to_owned);
        let error = fake.reader().ports().await.unwrap_err();
        assert!(
            matches!(error, Error::WrongModel { .. } | Error::UnknownModel { .. }),
            "{file:?}: {error}"
        );
        assert!(error.to_string().contains("not sent"), "{error}");
    }
    assert_eq!(fake.state().logins, 0);
    let mut sure = fake.reader().accept_any_model();
    sure.ports().await.unwrap();
}

/// Something else can get the address while a monitor or a guard runs.
#[tokio::test]
async fn the_model_is_checked_before_each_login() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    switch.ports().await.unwrap();
    {
        let mut state = fake.state();
        state.model_file = Some("{'modelName':'a printer'}".to_owned());
        state.expire_sessions();
    }
    let error = switch.ports().await.unwrap_err();
    assert!(
        matches!(
            error,
            Error::WrongModel {
                before_login: true,
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(fake.state().logins, 1);
    fake.state().model_file = Some("{'modelName':'TEG-3102WS'}".to_owned());
    switch.ports().await.unwrap();
    assert_eq!(fake.state().logins, 2);
}

/// An answer that has a reason is not the end of a session. Reading tries another one, as the web page would.
#[tokio::test]
async fn refusals_with_status_401_are_read_once_more() {
    let fake = FakeSwitch::start().await;
    fake.state().refusal_status = 401;
    let mut switch = fake.reader();
    let error = switch.read(Area::Gvrp).await.unwrap_err();
    assert!(matches!(error, Error::Unavailable { .. }), "{error}");
    let reads = fake
        .state()
        .received
        .iter()
        .filter(|request| request.path == "/api/gvrp")
        .count();
    assert_eq!((reads, fake.state().logins), (2, 2));
}

#[tokio::test]
async fn modules_that_are_not_told_about_are_not_missing() {
    let fake = FakeSwitch::start().await;
    fake.state().no_sfp = true;
    let mut switch = fake.reader();
    let error = switch.sfps().await.unwrap_err();
    assert!(error.to_string().contains("SFPInformation"), "{error}");
    let facts = switch.facts(&[]).await.unwrap();
    assert!(facts.sfps.is_empty());
    assert!(
        judge(&facts)[0].text.contains("SFPInformation"),
        "{:?}",
        judge(&facts)
    );
}

#[tokio::test]
async fn redirects_do_not_repeat_the_password() {
    let fake = FakeSwitch::start().await;
    let other = FakeSwitch::start().await;
    fake.state().redirects_login = Some(format!("http://{}/api/system/login", other.host()));
    let error = fake.reader().ports().await.unwrap_err();
    assert!(
        matches!(error, Error::Status { status: 307, .. }),
        "{error}"
    );
    assert!(other.state().received.is_empty());
}

#[tokio::test]
async fn clients_without_a_password_say_so() {
    let fake = FakeSwitch::start().await;
    let mut switch =
        Switch::with_timing("switch", fake.route(), None, Timing::for_tests()).unwrap();
    assert!(matches!(switch.ports().await, Err(Error::PasswordNeeded)));
    assert!(fake.state().received.is_empty());
}

#[tokio::test]
async fn reading_is_tried_again() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    fake.state().failing_reads = 2;
    switch.ports().await.unwrap();
    fake.state().failing_reads = 3;
    let error = switch.ports().await.unwrap_err();
    assert!(
        matches!(error, Error::Status { status: 503, .. }),
        "{error}"
    );
}

#[tokio::test]
async fn switches_that_do_not_answer_are_given_up_on() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    switch.system().await.unwrap();
    fake.state().silent = 100;
    let start = Instant::now();
    let error = switch.ports().await.unwrap_err();
    assert!(matches!(error, Error::Http { .. }), "{error}");
    assert!(start.elapsed() < Duration::from_secs(20));
    assert!(error.to_string().contains("through lo"), "{error}");
    fake.state().silent = 0;
    fake.state().dead = true;
    let error = switch.ports().await.unwrap_err();
    assert!(matches!(error, Error::Http { .. }), "{error}");
}

#[tokio::test]
async fn the_chosen_adapter_is_used() {
    let fake = FakeSwitch::start().await;
    let route = trendnet_teg3102ws_config::Route::new(&fake.host())
        .unwrap()
        .via("zz-missing0", None)
        .unwrap();
    let login = Some(FakeSwitch::login());
    let mut switch = Switch::with_timing("switch", route, login, Timing::for_tests()).unwrap();
    let error = switch.ports().await.unwrap_err();
    assert!(error.to_string().contains("zz-missing0"), "{error}");
    assert!(fake.state().received.is_empty());
}

#[tokio::test]
async fn ending_the_session_is_only_done_when_asked_for() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    switch.logout().await.unwrap();
    switch.ports().await.unwrap();
    switch.logout().await.unwrap();
    switch.logout().await.unwrap();
    let state = fake.state();
    let logouts = state
        .received
        .iter()
        .filter(|request| request.path == "/api/system/logout");
    assert_eq!(logouts.count(), 1);
}

#[tokio::test]
async fn another_switch_at_the_same_address_is_noticed() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    fake.client_in(directory.path()).recognize().await.unwrap();
    fake.state().mac = OTHER_SWITCH_MAC.to_owned();
    let mut switch = fake.client_in(directory.path());
    // Reading is fine.
    switch.ports().await.unwrap();
    let error = switch.recognize().await.unwrap_err();
    assert!(matches!(error, Error::WrongSwitch { .. }), "{error}");
    switch.forget_mac().unwrap();
    switch.recognize().await.unwrap();
    // The configuration has the last word.
    let expected = SWITCH_MAC.parse().ok();
    let mut strict = fake.client_in(directory.path()).expecting(expected);
    assert!(matches!(
        strict.recognize().await,
        Err(Error::WrongSwitch { .. })
    ));
    fake.state().mac = "junk".to_owned();
    let mut strange = fake.client_in(directory.path());
    assert!(matches!(strange.recognize().await, Err(Error::MacUnknown)));
    fake.state().mac = SWITCH_MAC.to_owned();
    fake.state().model = "TPE-3102WS".to_owned();
    let mut strange = fake.client_in(directory.path());
    assert!(matches!(
        strange.recognize().await,
        Err(Error::WrongModel { .. })
    ));
}

#[tokio::test]
async fn a_switch_with_default_settings_is_judged() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    let other = OTHER_SWITCH_MAC.parse().unwrap();
    let facts = switch.facts(&[other]).await.unwrap();
    assert!(facts.unread.is_empty(), "{:?}", facts.unread);
    let bad: Vec<_> = judge(&facts)
        .into_iter()
        .filter(|finding| finding.severity > Severity::Good)
        .collect();
    // The clock is all that is wrong.
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert_eq!(bad[0].area, "clock");
    fake.state().set("/ports/eee", "3", "enable", json!(true));
    let facts = switch.facts(&[]).await.unwrap();
    assert!(judge(&facts)[0].text.contains("port 3"));
    fake.state().default_password = true;
    let facts = fake.reader().facts(&[]).await.unwrap();
    assert!(
        judge(&facts)
            .iter()
            .any(|finding| finding.area == "password")
    );
}

#[tokio::test]
async fn monitors_go_without_what_is_not_there() {
    let fake = FakeSwitch::start().await;
    fake.state().set("/stp", "", "enable", json!(false));
    fake.state().running.remove("/lbd");
    let sample = fake.reader().sample().await.unwrap();
    assert!(sample.stp.is_empty() && sample.loops.is_empty());
    assert_eq!(sample.ports.len(), 18);
}

#[tokio::test]
async fn monitors_notice_what_happens() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    let first = switch.sample().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let second = switch.sample().await.unwrap();
    let quiet = Interval::between(&first, &second, Wide::default());
    assert!(quiet.events.is_empty(), "{:?}", quiet.events);
    assert!(quiet.ports[0].rx.mbps.unwrap() > 0.0);
    fake.state().pull_cable("2");
    fake.state().errors_per_look.insert(1, 4);
    fake.state().macs[2].1 = "1".to_owned();
    let third = switch.sample().await.unwrap();
    let events = Interval::between(&second, &third, Wide::default()).events;
    for text in [
        "port 2: 1000 Mbps -> down".to_owned(),
        "port 2: spanning tree Designated/Forwarding -> Disabled/Discarding".to_owned(),
        "port 1: 4 frames with errors".to_owned(),
        format!("{} moved from port 3 to port 1", nest_mac(3)),
    ] {
        assert!(events.contains(&text), "{text}: {events:?}");
    }
    fake.state().power_cycle();
    let fourth = switch.sample().await.unwrap();
    let events = Interval::between(&third, &fourth, Wide::default()).events;
    assert!(events[0].contains("restarted"), "{events:?}");
}
