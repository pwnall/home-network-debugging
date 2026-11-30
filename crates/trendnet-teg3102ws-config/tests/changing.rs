//! Changing settings, against a fake switch.
//!
//! The tests say what exactly is sent, and that the running and the saved settings are right afterwards.

mod support;

use std::future::pending;
use std::time::Duration;

use serde_json::{Value, json};
use support::{FakeSwitch, OTHER_SWITCH_MAC, SWITCH_MAC, State};
use trendnet_teg3102ws_config::{
    Aftermath, Applied, Change, Consent, Error, Plan, PortId, Result, Risk, Store, Switch,
};

fn changes(target: &str, assignments: &[&str]) -> Vec<Change> {
    Change::parse(target, assignments).unwrap()
}

async fn plan(switch: &mut Switch, target: &str, assignments: &[&str]) -> Plan {
    switch
        .plan(&changes(target, assignments), Consent::default())
        .await
        .unwrap()
}

async fn set(switch: &mut Switch, target: &str, assignments: &[&str]) -> Result<Applied> {
    let plan = plan(switch, target, assignments).await;
    switch.apply(&plan, pending(), |_| {}).await
}

/// Settings that nothing was changed in, neither the running nor the saved ones.
fn untouched(state: &State) -> bool {
    state.running == state.saved
}

#[tokio::test]
async fn plans_only_read() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "stp", &["priority=8192", "helloTime=1"]).await;
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.risk, Risk::Topology);
    let diffs: Vec<_> = plan.diffs().map(ToString::to_string).collect();
    assert_eq!(
        diffs,
        ["stp.priority: 4096 -> 8192", "stp.helloTime: 2 -> 1"]
    );
    assert!(plan.notes.iter().any(|note| note.contains("Nest network")));
    assert!(fake.state().changes().is_empty());
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn clients_that_may_only_read_do_so() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    let plan = plan(&mut switch, "system", &["systemContact=x"]).await;
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::ReadOnly { .. }), "{error}");
    for error in [
        switch.save_to_flash(false).await.unwrap_err(),
        switch.backup().await.unwrap_err(),
        switch.restart(|_| {}).await.unwrap_err(),
        switch
            .clear_counters(&[PortId::Physical(1)].into())
            .await
            .unwrap_err(),
        switch
            .cable_test(PortId::Physical(3), true)
            .await
            .unwrap_err(),
        switch
            .change_password(&trendnet_teg3102ws_config::Password::new("made-up-2"))
            .await
            .unwrap_err(),
        switch
            .change_address(
                &trendnet_teg3102ws_config::actions::AddressChange {
                    ip: support::SECOND_ADDRESS,
                    prefix: 8,
                    gateway: None,
                },
                |_| {},
            )
            .await
            .map(drop)
            .unwrap_err(),
    ] {
        assert!(matches!(error, Error::ReadOnly { .. }), "{error}");
    }
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn impossible_changes_are_not_even_asked_about() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    for (target, assignment) in [
        ("stp", "priority=1"),
        ("stp", "prio=4096"),
        ("stp", "enable=maybe"),
        ("eee", "enable=off"),
        ("stp.1", "priority=4096"),
        ("web", "httpsEnable=on"),
        ("vlans", "vlanName=x"),
        ("dhcp-snooping", "enable=on"),
        ("ports.1", "linkSpeedConf=fast"),
        ("storm.1", "broadcast=17"),
    ] {
        let result = switch
            .plan(&changes(target, &[assignment]), Consent::default())
            .await;
        assert!(result.is_err(), "{target} {assignment}");
    }
    assert!(fake.state().received.is_empty());
    // This needs the switch.
    let error = switch
        .plan(&changes("eee.9", &["enable=off"]), Consent::default())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("1, 2, 3"), "{error}");
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn a_change_is_made_and_verified() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let applied = set(&mut switch, "system", &["systemContact=somebody"])
        .await
        .unwrap();
    assert_eq!(applied.diffs.len(), 1);
    assert!(applied.collateral.is_empty() && applied.notes.is_empty());
    assert_eq!(applied.switch.key, "switch");
    {
        let state = fake.state();
        assert_eq!(
            state.change_lines(),
            [
                r#"PATCH /api/system/settings {"deviceName":"fake-switch","systemContact":"somebody","systemLocation":"Default Location"}"#
            ]
        );
        assert_eq!(
            state.get("/system/settings", "", "systemContact"),
            "somebody"
        );
        // Nothing is saved, and that is remembered.
        assert_eq!(state.saves, 0);
        assert_eq!(
            state.saved["/system/settings"]["systemContact"],
            "Default Contact"
        );
    }
    let unsaved = switch.unsaved().await.unwrap().unwrap();
    assert_eq!(
        unsaved.list(),
        [r#"system.systemContact: "Default Contact" -> "somebody""#]
    );
    set(&mut switch, "system", &["systemContact=Default Contact"])
        .await
        .unwrap();
    assert_eq!(switch.unsaved().await.unwrap(), None);
}

#[tokio::test]
async fn nothing_is_sent_if_nothing_changes() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "rstp.1-3", &["pathCost=1", "edgePortConf=yes"]).await;
    assert!(plan.is_empty());
    let applied = switch.apply(&plan, pending(), |_| {}).await.unwrap();
    assert!(applied.diffs.is_empty());
    assert!(fake.state().changes().is_empty());
    assert_eq!(switch.unsaved().await.unwrap(), None);
}

/// Each area, with what is sent for it. `tests` in src/api.rs has more of these.
#[tokio::test]
async fn every_area_can_be_changed_and_changed_back() {
    let fake = FakeSwitch::start().await;
    for (target, there, back, sent) in [
        (
            "ports.3",
            "description=a b",
            "description=",
            r#"PATCH /api/ports [{"description":"a b","portID":"3"}]"#,
        ),
        (
            "ports.3",
            "linkSpeedConf=1G",
            "linkSpeedConf=Auto",
            r#"PATCH /api/ports [{"linkSpeedConf":"1G","portID":"3"}]"#,
        ),
        (
            "eee.3",
            "enable=on",
            "enable=off",
            r#"PATCH /api/ports/eee_extended [{"enable":true,"portNo":3}]"#,
        ),
        (
            "rstp.3",
            "pathCost=2000",
            "pathCost=1",
            r#"PATCH /api/stp/rstp [{"pathCost":2000,"portID":"3"}]"#,
        ),
        (
            "loops",
            "enable=on",
            "enable=off",
            r#"PATCH /api/lbd {"enable":true}"#,
        ),
        (
            "igmp",
            "enable=on",
            "enable=off",
            r#"PATCH /api/igmp {"enable":true,"reportSuppression":5}"#,
        ),
        (
            "multicast-filter",
            "enable=on",
            "enable=off",
            r#"PATCH /api/multicastfilter {"enable":true}"#,
        ),
        (
            "storm.2",
            "broadcast=1024",
            "broadcast=0",
            r#"PATCH /api/ports/stormcontrol [{"broadcast":1024,"portNo":2,"unknownMulticast":0,"unknownUnicast":0}]"#,
        ),
        (
            "dos",
            "enable=on",
            "enable=off",
            r#"PATCH /api/system/settings/dos {"enable":true}"#,
        ),
        (
            "cli",
            "sshEnable=on",
            "sshEnable=off",
            r#"PATCH /api/system/settings/session/cli {"sshEnable":true,"telnetEnable":false,"timeout":5}"#,
        ),
        (
            "jumbo",
            "frameSize=9216",
            "frameSize=1522",
            r#"PATCH /api/system/settings/jumboframe_extended {"frameSize":9216}"#,
        ),
        (
            "mac",
            "agingTime=60",
            "agingTime=300",
            r#"PATCH /api/macaddr {"agingTime":60}"#,
        ),
        (
            "lldp",
            "enable=on",
            "enable=off",
            r#"PATCH /api/lldp {"enable":true,"holdtime":4,"reinitDelay":2,"transmitDelay":2,"transmitInterval":30}"#,
        ),
    ] {
        fake.state().received.clear();
        let mut switch = fake.client();
        let applied = set(&mut switch, target, &[there]).await.unwrap();
        assert_eq!(applied.diffs.len(), 1, "{target}: {applied:?}");
        assert!(applied.collateral.is_empty(), "{target}: {applied:?}");
        assert_eq!(fake.state().change_lines(), [sent]);
        assert!(!untouched(&fake.state()), "{target}");
        set(&mut switch, target, &[back]).await.unwrap();
        assert!(untouched(&fake.state()), "{target}");
    }
    assert_eq!(fake.state().saves, 0);
}

#[tokio::test]
async fn features_can_be_turned_off_that_cannot_be_turned_on() {
    let fake = FakeSwitch::start().await;
    fake.state()
        .set("/system/settings/dhcpsnp", "", "enable", json!(true));
    fake.state()
        .set("/system/settings/qos", "", "enable", json!(true));
    let mut switch = fake.client();
    set(&mut switch, "dhcp-snooping", &["enable=off"])
        .await
        .unwrap();
    set(&mut switch, "qos", &["enable=off"]).await.unwrap();
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn changes_that_are_ignored_are_noticed() {
    let fake = FakeSwitch::start().await;
    fake.state().lies.insert("/system/settings".to_owned());
    let mut switch = fake.client();
    let error = set(&mut switch, "system", &["systemContact=x"])
        .await
        .unwrap_err();
    let Error::NotApplied { wrong, outcome } = &error else {
        panic!("{error}");
    };
    assert_eq!(wrong.len(), 1);
    assert_eq!(*outcome, Aftermath::Unchanged);
    assert!(untouched(&fake.state()));
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn a_refused_change_is_undone() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    // The switch takes the description before it refuses the speed.
    let error = set(
        &mut switch,
        "ports.1",
        &["description=x", "linkSpeedConf=10G"],
    )
    .await
    .unwrap_err();
    let Error::Rejected {
        code: 814, outcome, ..
    } = &error
    else {
        panic!("{error}");
    };
    assert!(
        matches!(outcome, Aftermath::RolledBack { diffs, .. } if diffs.len() == 1),
        "{outcome}"
    );
    assert!(
        error.to_string().contains("does not have this speed"),
        "{error}"
    );
    let state = fake.state();
    assert!(untouched(&state));
    assert_eq!(
        state.change_lines(),
        [
            r#"PATCH /api/ports [{"description":"x","linkSpeedConf":"10G","portID":"1"}]"#,
            r#"PATCH /api/ports [{"description":"","portID":"1"}]"#,
        ]
    );
}

#[tokio::test]
async fn a_user_who_may_not_change_things_is_told() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "jumbo", &["frameSize=9000"]).await;
    let path = "/system/settings/jumboframe_extended";
    fake.state().forbids.insert(path.to_owned());
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(error.chain().contains("does not let this user"), "{error}");
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged));
    assert_eq!(fake.state().changes().len(), 1);
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn a_change_that_cannot_be_undone_is_told() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let plan = plan(
        &mut switch,
        "ports.1",
        &["description=x", "linkSpeedConf=10G"],
    )
    .await;
    let changed = std::cell::Cell::new(0);
    let error = switch
        .apply(&plan, pending(), |text| {
            // From now on, the switch takes nothing any more.
            if text.contains("Looking at") {
                fake.state().refuses.insert("/ports".to_owned(), 6);
                changed.set(changed.get() + 1);
            }
        })
        .await
        .unwrap_err();
    assert_eq!(changed.get(), 1);
    let Some(Aftermath::LeftChanged(left)) = error.aftermath() else {
        panic!("{error}");
    };
    assert_eq!(left.len(), 1);
    assert!(error.to_string().contains("STILL THERE"), "{error}");
    assert!(error.to_string().contains("power cycle"), "{error}");
    let unsaved = switch.unsaved().await.unwrap().unwrap();
    assert_eq!(unsaved.list(), [r#"ports.1.description: "" -> "x""#]);
    // A power cycle does undo it, and this tool notices.
    fake.state().power_cycle();
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn an_answer_that_gets_lost_is_not_an_error_if_all_is_well() {
    let fake = FakeSwitch::start().await;
    fake.state().loses_answers = 1;
    let mut switch = fake.client();
    let applied = set(&mut switch, "system", &["systemContact=x"])
        .await
        .unwrap();
    assert_eq!(applied.diffs.len(), 1);
    assert!(
        applied.notes[0].contains("there was an error"),
        "{:?}",
        applied.notes
    );
    // Never sent twice.
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn a_change_that_gets_lost_is_told() {
    let fake = FakeSwitch::start().await;
    fake.state().loses_answers = 1;
    fake.state().lies.insert("/system/settings".to_owned());
    let mut switch = fake.client();
    let error = set(&mut switch, "system", &["systemContact=x"])
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Interrupted { .. }), "{error}");
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged));
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn a_switch_that_goes_away_leaves_unknown_settings() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "system", &["systemContact=x"]).await;
    let error = switch
        .apply(&plan, pending(), |text| {
            if text.starts_with("changing") {
                fake.state().dead = true;
            }
        })
        .await
        .unwrap_err();
    assert!(
        matches!(error.aftermath(), Some(Aftermath::Unknown(_))),
        "{error}"
    );
    // It may have been made, so it may not be saved.
    let store = Store::open(directory.path(), "switch").unwrap();
    assert!(store.load().unwrap().unsaved.is_some());
}

#[tokio::test]
async fn old_settings_that_are_still_shown_are_not_believed_at_once() {
    let fake = FakeSwitch::start().await;
    fake.state().stale_reads = 3;
    let mut switch = fake.client();
    set(&mut switch, "system", &["systemContact=x"])
        .await
        .unwrap();
    assert_eq!(
        fake.state().get("/system/settings", "", "systemContact"),
        "x"
    );
}

#[tokio::test]
async fn other_changes_at_the_same_time_are_told() {
    let fake = FakeSwitch::start().await;
    fake.state().collateral = Some((
        "/system/settings".to_owned(),
        String::new(),
        "systemLocation".to_owned(),
        json!("elsewhere"),
    ));
    let mut switch = fake.client();
    let applied = set(&mut switch, "system", &["systemContact=x"])
        .await
        .unwrap();
    assert_eq!((applied.diffs.len(), applied.collateral.len()), (1, 1));
    assert_eq!(applied.collateral[0].key.name, "systemLocation");
}

#[tokio::test]
async fn plans_that_are_too_old_are_not_made() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "system", &["systemContact=x"]).await;
    fake.state()
        .set("/system/settings", "", "systemContact", json!("other"));
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Outdated { .. }), "{error}");
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn plans_for_another_switch_are_not_made() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let plan = plan(
        &mut fake.client_in(directory.path()),
        "system",
        &["systemContact=x"],
    )
    .await;
    fake.state().mac = OTHER_SWITCH_MAC.to_owned();
    // Also without a memory.
    for mut switch in [fake.client_in(directory.path()), fake.client()] {
        let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
        assert!(matches!(error, Error::WrongSwitch { .. }), "{error}");
    }
    let mut switch = fake.client_in(directory.path());
    let error = switch
        .plan(&changes("system", &["systemContact=y"]), Consent::default())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::WrongSwitch { .. }), "{error}");
    let error = switch.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::WrongSwitch { .. }), "{error}");
    let error = switch.restart(|_| {}).await.unwrap_err();
    assert!(matches!(error, Error::WrongSwitch { .. }), "{error}");
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn a_session_that_ends_because_of_a_change_is_not_a_failure() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "cli", &["timeout=10"]).await;
    fake.state().ends_sessions_after_change = true;
    switch.apply(&plan, pending(), |_| {}).await.unwrap();
    let state = fake.state();
    assert_eq!(state.get("/system/settings/session/cli", "", "timeout"), 10);
    assert_eq!((state.changes().len(), state.logins), (1, 2));
}

#[tokio::test]
async fn a_session_that_ended_before_a_change_is_replaced() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "system", &["systemContact=x"]).await;
    switch
        .apply(&plan, pending(), |text| {
            if text.starts_with("changing") {
                fake.state().expire_sessions();
            }
        })
        .await
        .unwrap();
    let state = fake.state();
    assert_eq!(state.get("/system/settings", "", "systemContact"), "x");
    // The first one was not taken.
    let sent = state.changes();
    assert_eq!(sent.len(), 2);
    assert_ne!(sent[0].token, sent[1].token);
}

#[tokio::test]
async fn members_of_a_trunk_are_refused_before_the_switch_does() {
    let fake = FakeSwitch::start().await;
    {
        let mut state = fake.state();
        let trunk = &mut state.running.get_mut("/lag").unwrap()["portTrunkings"][1];
        trunk["mode"] = json!(2);
        trunk["memberPorts"] = json!("5,6");
    }
    let mut switch = fake.client();
    let error = switch
        .plan(&changes("rstp.4-5", &["pathCost=2"]), Consent::default())
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "port 5 belongs to the trunk t2, and cannot be changed by itself"
    );
    assert!(fake.state().changes().is_empty());
    plan(&mut switch, "rstp.4", &["pathCost=2"]).await;
}

#[tokio::test]
async fn the_port_of_this_computer_is_protected() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let attempt = changes("ports.8", &["enable=off"]);
    let error = switch.plan(&attempt, Consent::default()).await.unwrap_err();
    assert!(error.to_string().contains("through port 8"), "{error}");
    // A description does no harm.
    plan(&mut switch, "ports.8", &["description=x"]).await;
    let consent = Consent {
        own_port: true,
        ..Consent::default()
    };
    let forced = switch.plan(&attempt, consent).await.unwrap();
    assert!(
        forced.notes[0].contains("through port 8"),
        "{:?}",
        forced.notes
    );
    // When it cannot be told, any port could be the one.
    fake.state().macs.retain(|entry| entry.1 != "8");
    let error = switch
        .plan(&changes("ports.1", &["enable=off"]), Consent::default())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not known"), "{error}");
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn turning_spanning_tree_off_needs_more_than_a_yes() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    for (target, assignment) in [("stp", "enable=off"), ("rstp.1", "enable=off")] {
        let attempt = changes(target, &[assignment]);
        let error = switch.plan(&attempt, Consent::default()).await.unwrap_err();
        assert!(matches!(error, Error::TooDangerous { .. }), "{error}");
        let consent = Consent {
            danger: true,
            ..Consent::default()
        };
        assert_eq!(
            switch.plan(&attempt, consent).await.unwrap().risk,
            Risk::Dangerous
        );
    }
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn values_that_do_not_fit_together_are_refused() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let attempt = changes("stp", &["forwardDelay=4"]);
    let error = switch.plan(&attempt, Consent::default()).await.unwrap_err();
    assert!(error.to_string().contains("maximumAge"), "{error}");
    plan(&mut switch, "stp", &["forwardDelay=4", "maximumAge=6"]).await;
}

#[tokio::test]
async fn eee_waits_for_the_job_and_for_the_link() {
    let fake = FakeSwitch::start().await;
    fake.state().set("/ports/eee", "3", "enable", json!(true));
    let mut switch = fake.client();
    let mut said = Vec::new();
    let plan = plan(&mut switch, "eee.3", &["enable=off"]).await;
    let applied = switch
        .apply(&plan, pending(), |text| said.push(text.to_owned()))
        .await
        .unwrap();
    assert_eq!(applied.diffs.len(), 1);
    assert_eq!(
        said,
        [
            "changing eee.3",
            "the switch is working on it",
            "waiting until port 3 is back"
        ]
    );
    let state = fake.state();
    assert_eq!(state.get("/ports/eee", "3", "enable"), false);
    let lines: Vec<_> = state
        .received
        .iter()
        .map(|request| request.line())
        .collect();
    let after = |line: &str| lines.iter().position(|found| found == line).unwrap();
    let job = after("GET /tmp/eee.json");
    assert!(job > after("PATCH /api/ports/eee_extended"));
    assert_eq!(
        lines
            .iter()
            .filter(|line| **line == "GET /tmp/eee.json")
            .count(),
        2
    );
    // The file is asked for with the token, and on the same switch.
    assert!(state.received[job].token.is_some());
}

#[tokio::test]
async fn jobs_can_fail_while_they_run() {
    let fake = FakeSwitch::start().await;
    fake.state().job_polls = 4;
    fake.state().job_error_at_first = Some(5700);
    let mut switch = fake.client();
    set(&mut switch, "eee.5", &["enable=on"]).await.unwrap();
    assert_eq!(fake.state().get("/ports/eee", "5", "enable"), true);
}

#[tokio::test]
async fn jobs_that_fail_are_failures() {
    for missing_file_is_page in [true, false] {
        let fake = FakeSwitch::start().await;
        fake.state().missing_file_is_page = missing_file_is_page;
        fake.state().job_error = Some(5700);
        let mut switch = fake.client();
        let error = set(&mut switch, "eee.5", &["enable=on"]).await.unwrap_err();
        let Error::JobFailed {
            code: 5700,
            outcome,
            ..
        } = &error
        else {
            panic!("{error}");
        };
        assert_eq!(*outcome, Aftermath::Unchanged);
        assert!(
            error.to_string().contains("EEE setting of a port failed"),
            "{error}"
        );
        assert!(untouched(&fake.state()));

        fake.state().job_error = Some(8506);
        let error = set(&mut switch, "jumbo", &["frameSize=9000"])
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::JobFailed { code: 8506, .. }),
            "{error}"
        );
        assert!(untouched(&fake.state()));
    }
}

/// The switch said that it takes the change. So it may make it whenever it gets to it.
#[tokio::test]
async fn jobs_that_do_not_end_are_not_called_unchanged() {
    for target in ["jumbo", "eee.5"] {
        let fake = FakeSwitch::start().await;
        let directory = tempfile::tempdir().unwrap();
        fake.state().job_time = Duration::from_secs(1000);
        fake.state().job_without_file = target == "eee.5";
        let mut switch = fake.client_in(directory.path());
        let assignment = if target == "jumbo" {
            "frameSize=9000"
        } else {
            "enable=on"
        };
        let error = set(&mut switch, target, &[assignment]).await.unwrap_err();
        assert!(matches!(error, Error::JobOpen { .. }), "{error}");
        assert!(
            matches!(error.aftermath(), Some(Aftermath::Unknown(_))),
            "{error}"
        );
        assert!(error.to_string().contains("may still make it"), "{error}");
        assert!(untouched(&fake.state()));
        // It is remembered, in case it is made.
        assert!(switch.unsaved().await.unwrap().is_some(), "{target}");
    }
}

#[tokio::test]
async fn jobs_whose_answer_gets_lost_are_not_called_unchanged() {
    let fake = FakeSwitch::start().await;
    fake.state().job_time = Duration::from_secs(1000);
    fake.state().loses_answers = 1;
    let mut switch = fake.client();
    let error = set(&mut switch, "eee.5", &["enable=on"]).await.unwrap_err();
    assert!(
        matches!(error.aftermath(), Some(Aftermath::Unknown(_))),
        "{error}"
    );
}

#[tokio::test]
async fn jobs_that_end_late_are_undone() {
    let fake = FakeSwitch::start().await;
    fake.state().job_without_file = true;
    fake.state().job_time = Duration::from_secs(1000);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.2", &["enable=on"]).await;
    let error = switch
        .apply(&plan, pending(), |text| {
            if text.contains("Looking at what came of it") {
                fake.state().finish_jobs();
            }
        })
        .await
        .unwrap_err();
    assert!(matches!(error, Error::JobOpen { .. }), "{error}");
    assert!(
        matches!(error.aftermath(), Some(Aftermath::RolledBack { .. })),
        "{error}"
    );
    assert!(untouched(&fake.state()));
}

/// The switch makes the change, although nothing can be learned from the file.
#[tokio::test]
async fn jobs_without_a_result_are_judged_by_the_settings() {
    for without_file in [true, false] {
        let fake = FakeSwitch::start().await;
        fake.state().job_without_file = without_file;
        fake.state().job_polls = 100_000;
        let mut switch = fake.client();
        let applied = set(&mut switch, "eee.5", &["enable=on"]).await.unwrap();
        assert!(
            applied.notes[0].contains("has the new value"),
            "{applied:?}"
        );
    }
}

/// Each login may end other sessions, and too many may lock the user out, also from undoing.
#[tokio::test]
async fn results_that_need_a_session_again_and_again_get_one_login() {
    let fake = FakeSwitch::start().await;
    fake.state().files_need_more = true;
    let mut switch = fake.client();
    set(&mut switch, "eee.5", &["enable=on"]).await.unwrap();
    assert_eq!(fake.state().logins, 2);
}

/// The requests to the ports between two changes.
fn looks_between_changes(state: &State) -> Vec<usize> {
    let mut looks = Vec::new();
    for request in &state.received {
        if request.changes() {
            looks.push(0);
        } else if request.path == "/api/ports"
            && let Some(last) = looks.last_mut()
        {
            *last += 1;
        }
    }
    looks
}

#[tokio::test]
async fn links_are_reset_one_after_the_other() {
    let fake = FakeSwitch::start().await;
    fake.state().reset_looks = 3;
    let mut switch = fake.client();
    let applied = set(&mut switch, "eee.1-3", &["enable=on"]).await.unwrap();
    assert_eq!(applied.diffs.len(), 3);
    let state = fake.state();
    assert_eq!(
        state.change_lines(),
        [1, 2, 3].map(|port| format!(
            r#"PATCH /api/ports/eee_extended [{{"enable":true,"portNo":{port}}}]"#
        ))
    );
    // Three looks at a link that is down, and two at one that is up.
    assert!(
        looks_between_changes(&state)
            .iter()
            .all(|looks| *looks >= 5)
    );
}

#[tokio::test]
async fn a_port_that_stays_down_undoes_everything() {
    let fake = FakeSwitch::start().await;
    fake.state().stays_down.insert("2".to_owned());
    let mut switch = fake.client();
    let error = set(&mut switch, "eee.1-3", &["enable=on"])
        .await
        .unwrap_err();
    let Error::LinkLost { port, why, outcome } = &error else {
        panic!("{error}");
    };
    assert_eq!(
        (port.to_string().as_str(), why.as_str()),
        ("2", "its link is down")
    );
    assert!(
        matches!(outcome, Aftermath::RolledBack { diffs, .. } if diffs.len() == 2),
        "{outcome}"
    );
    // The settings are what they were, but the network is not.
    assert!(
        error.to_string().ends_with("BUT port 2 has no link"),
        "{error}"
    );
    let state = fake.state();
    assert!(untouched(&state));
    // In reverse order, and the third port is left alone.
    let bodies: Vec<_> = state
        .changes()
        .iter()
        .map(|sent| sent.body[0].clone())
        .collect();
    let sent = |port: u8, enable: bool| json!({"portNo": port, "enable": enable});
    assert_eq!(
        bodies,
        [sent(1, true), sent(2, true), sent(2, false), sent(1, false)]
    );
}

#[tokio::test]
async fn a_unit_that_goes_over_to_its_radio_undoes_everything() {
    let fake = FakeSwitch::start().await;
    fake.state().moves_to.insert("3".to_owned(), "1".to_owned());
    let mut switch = fake.client();
    let error = set(&mut switch, "ports.3", &["linkSpeedConf=100M_F"])
        .await
        .unwrap_err();
    let Error::LinkLost { why, .. } = &error else {
        panic!("{error}");
    };
    assert!(why.contains("nothing that was there"), "{why}");
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn ports_without_a_link_are_not_waited_for() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    set(&mut switch, "eee.5", &["enable=on"]).await.unwrap();
    set(&mut switch, "ports.6", &["enable=off"]).await.unwrap();
    // A port that is turned off does not come back.
    set(&mut switch, "ports.4", &["enable=off"]).await.unwrap();
    assert_eq!(fake.state().get("/ports", "4", "enable"), false);
}

#[tokio::test]
async fn silent_devices_are_not_waited_for() {
    let fake = FakeSwitch::start().await;
    fake.state().macs.retain(|entry| entry.1 != "2");
    let mut switch = fake.client();
    let applied = set(&mut switch, "eee.2", &["enable=on"]).await.unwrap();
    assert!(applied.notes.is_empty(), "{applied:?}");
}

/// A computer that sleeps does not talk after its link was reset. Undoing would reset it once more.
#[tokio::test]
async fn sleeping_devices_are_waited_for_for_a_while() {
    let fake = FakeSwitch::start().await;
    {
        let mut state = fake.state();
        state.macs.retain(|entry| entry.1 != "2");
        state
            .macs
            .push(("02:00:00:00:00:02".to_owned(), "2".to_owned()));
        state.moves_to.insert("2".to_owned(), "none".to_owned());
    }
    let mut switch = fake.client();
    let applied = set(&mut switch, "eee.2", &["enable=on"]).await.unwrap();
    assert!(
        applied.notes[0].contains("no device was seen there yet"),
        "{applied:?}"
    );
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn stopping_undoes_what_was_done() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1-3", &["enable=on"]).await;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let mut stop = Some(stop);
    let error = switch
        .apply(
            &plan,
            async move {
                let _ = stopped.await;
            },
            |text| {
                if text == "waiting until port 2 is back" {
                    // It is said again when the change is undone.
                    drop(stop.take());
                }
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Stopped { .. }), "{error}");
    assert!(error.aftermath().unwrap().is_good(), "{error}");
    let state = fake.state();
    assert!(untouched(&state));
    assert!(
        !state
            .changes()
            .iter()
            .any(|sent| sent.body[0]["portNo"] == 3)
    );
}

#[tokio::test]
async fn stopping_before_the_beginning_changes_nothing() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1", &["enable=on"]).await;
    let error = switch
        .apply(&plan, std::future::ready(()), |_| {})
        .await
        .unwrap_err();
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged));
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn two_programs_do_not_change_a_switch_at_once() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "system", &["systemContact=x"]).await;
    let store = Store::open(directory.path(), "switch").unwrap();
    let lock = store.lock_writer().unwrap();
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Busy), "{error}");
    assert!(matches!(
        switch.save_to_flash(false).await,
        Err(Error::Busy)
    ));
    assert!(matches!(switch.restart(|_| {}).await, Err(Error::Busy)));
    assert!(fake.state().changes().is_empty());
    drop(lock);
    switch.apply(&plan, pending(), |_| {}).await.unwrap();
}

#[tokio::test]
async fn a_lost_login_before_a_change_changes_nothing() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "system", &["systemContact=x"]).await;
    fake.state().expire_sessions();
    fake.state().locked = true;
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::LockedOut), "{error}");
    assert!(error.aftermath().is_none());
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn undoing_needs_no_login() {
    let fake = FakeSwitch::start().await;
    fake.state().locks_after_change = true;
    fake.state().stays_down.insert("1".to_owned());
    let mut switch = fake.client();
    let error = set(&mut switch, "eee.1", &["enable=on"]).await.unwrap_err();
    assert!(
        matches!(error.aftermath(), Some(Aftermath::RolledBack { .. })),
        "{error}"
    );
    let state = fake.state();
    assert!(untouched(&state) && state.locked);
    assert_eq!(state.logins, 1);
}

#[tokio::test]
async fn restored_snapshots_only_have_what_can_be_changed() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let before = switch.snapshot().await.unwrap();
    {
        let mut state = fake.state();
        state.set("/ports/eee", "2", "enable", json!(true));
        state.set(
            "/stp",
            "",
            "globalStpSettings",
            json!({"priority": 32768, "forwardDelay": 15,
            "maximumAge": 20, "txHoldCount": 6, "helloTime": 2, "configurationName": "region",
            "configurationRev": 0}),
        );
        state.running.get_mut("/customize_vlan").unwrap()[0]["vlanName"] = json!("other");
    }
    let now = switch.snapshot().await.unwrap();
    let (mut possible, mut impossible) = (Vec::new(), Vec::new());
    for diff in now.compare(&before).settings {
        match diff.change() {
            Ok(change) => possible.push(change),
            Err(why) => impossible.push((diff.area, why)),
        }
    }
    assert_eq!(possible.len(), 2, "{possible:?}");
    assert_eq!(impossible.len(), 1, "{impossible:?}");
    assert_eq!(impossible[0].0, "vlans");
    let plan = switch.plan(&possible, Consent::default()).await.unwrap();
    assert_eq!(plan.steps.len(), 2);
    switch.apply(&plan, pending(), |_| {}).await.unwrap();
    let after = switch.snapshot().await.unwrap();
    assert_eq!(after.compare(&before).settings.len(), 1);
    assert_eq!(
        fake.state().get("/ports/eee", "2", "enable"),
        Value::Bool(false)
    );
}

/// The switch takes the description before it refuses the speed, and still shows the old one for a while.
#[tokio::test]
async fn old_settings_are_not_believed_at_once_after_a_refusal() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(
        &mut switch,
        "ports.1",
        &["description=x", "linkSpeedConf=10G"],
    )
    .await;
    fake.state().stale_reads = 2;
    let error = switch
        .apply(&plan, pending(), |text| {
            if text.starts_with("putting") {
                fake.state().stale_reads = 0;
            }
        })
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Rejected { .. }), "{error}");
    assert!(
        matches!(error.aftermath(), Some(Aftermath::RolledBack { .. })),
        "{error}"
    );
    assert!(untouched(&fake.state()));
}

fn port_4_is_turned_off(state: &mut State) {
    state.collateral = Some((
        "/ports".to_owned(),
        "4".to_owned(),
        "enable".to_owned(),
        json!(false),
    ));
}

/// The firmware could take missing values for their defaults.
#[tokio::test]
async fn harmful_changes_that_nobody_asked_for_are_undone() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    for port in ["3", "4"] {
        fake.state().collateral = Some((
            "/ports".to_owned(),
            port.to_owned(),
            "enable".to_owned(),
            json!(false),
        ));
        let error = set(&mut switch, "ports.3", &["description=tv"])
            .await
            .unwrap_err();
        let Error::Unasked { diffs, outcome } = &error else {
            panic!("{error}");
        };
        assert_eq!(
            diffs[0].to_string(),
            format!("ports.{port}.enable: true -> false")
        );
        assert!(
            matches!(outcome, Aftermath::RolledBack { diffs, .. } if diffs.len() == 2),
            "{outcome}"
        );
        assert!(untouched(&fake.state()));
        assert_eq!(switch.unsaved().await.unwrap(), None);
    }
}

#[tokio::test]
async fn a_change_that_is_ignored_and_does_harm_is_not_called_unchanged() {
    let fake = FakeSwitch::start().await;
    fake.state().lies.insert("/ports".to_owned());
    port_4_is_turned_off(&mut fake.state());
    let mut switch = fake.client();
    let error = {
        let plan = plan(&mut switch, "ports.3", &["description=x"]).await;
        switch
            .apply(&plan, pending(), |text| {
                if text.starts_with("putting") {
                    fake.state().lies.clear();
                }
            })
            .await
            .unwrap_err()
    };
    assert!(matches!(error, Error::NotApplied { .. }), "{error}");
    let Some(Aftermath::RolledBack { diffs, .. }) = error.aftermath() else {
        panic!("{error}");
    };
    assert_eq!(diffs[0].to_string(), "ports.4.enable: true -> false");
    assert!(untouched(&fake.state()));
}

/// No more ports are touched once a first one did harm elsewhere.
#[tokio::test]
async fn harm_to_another_port_ends_the_work() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "rstp.1-3", &["pathCost=2"]).await;
    fake.state().collateral = Some((
        "/stp/rstp".to_owned(),
        "9".to_owned(),
        "enable".to_owned(),
        json!(false),
    ));
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Unasked { .. }), "{error}");
    let sent = fake.state().change_lines();
    assert_eq!(
        sent,
        [
            r#"PATCH /api/stp/rstp [{"pathCost":2,"portID":"1"}]"#,
            r#"PATCH /api/stp/rstp [{"enable":true,"portID":"9"}]"#,
            r#"PATCH /api/stp/rstp [{"pathCost":1,"portID":"1"}]"#,
        ]
    );
    assert!(untouched(&fake.state()));
}

/// A switch that does not know the session is what another switch looks like.
#[tokio::test]
async fn a_request_is_not_sent_again_to_another_switch() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "stp", &["priority=32768"]).await;
    let error = switch
        .apply(&plan, pending(), |text| {
            if text.starts_with("changing") {
                fake.state().mac = OTHER_SWITCH_MAC.to_owned();
                fake.state().expire_sessions();
            }
        })
        .await
        .unwrap_err();
    assert!(
        error.chain().contains("another switch"),
        "{}",
        error.chain()
    );
    assert!(untouched(&fake.state()));
    // The first one was not taken.
    assert_eq!(fake.state().changes().len(), 1);
}

/// Cables are swapped while several ports are put back.
#[tokio::test]
async fn another_switch_does_not_get_the_rest_of_the_old_settings() {
    for forgets_sessions in [true, false] {
        let fake = FakeSwitch::start().await;
        fake.state().stays_down.insert("3".to_owned());
        let mut switch = fake.client();
        let plan = plan(&mut switch, "eee.1-3", &["enable=on"]).await;
        let error = switch
            .apply(&plan, pending(), |text| {
                if text.starts_with("putting eee.2 back") {
                    fake.state().mac = OTHER_SWITCH_MAC.to_owned();
                    if forgets_sessions {
                        fake.state().expire_sessions();
                    }
                }
            })
            .await
            .unwrap_err();
        let Some(Aftermath::Unknown(why)) = error.aftermath() else {
            panic!("{error}");
        };
        assert!(why.contains("another switch"), "{why}");
        let undone: Vec<_> = fake
            .state()
            .changes()
            .iter()
            .filter(|sent| sent.body[0]["enable"] == false)
            .map(|sent| sent.body[0]["portNo"].clone())
            .collect();
        assert_eq!(undone, [3], "{forgets_sessions}");
    }
}

#[tokio::test]
async fn a_device_that_does_not_say_who_it_is_is_not_changed() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.5-6", &["enable=on"]).await;
    let error = switch
        .apply(&plan, pending(), |text| {
            if text.starts_with("changing eee.5") {
                fake.state().mac = String::new();
            }
            // It tells again later.
            if text.contains("Looking at what came of it") {
                fake.state().mac = SWITCH_MAC.to_owned();
            }
        })
        .await
        .unwrap_err();
    assert!(
        error.chain().contains("does not tell its Ethernet address"),
        "{}",
        error.chain()
    );
    let state = fake.state();
    assert!(untouched(&state));
    assert!(
        !state
            .changes()
            .iter()
            .any(|sent| sent.body[0]["portNo"] == 6)
    );
}

#[tokio::test]
async fn texts_of_digits_stay_texts() {
    let fake = FakeSwitch::start().await;
    fake.state()
        .set("/system/settings", "", "systemLocation", json!("007"));
    let mut switch = fake.client();
    set(&mut switch, "system", &["systemContact=0201234567"])
        .await
        .unwrap();
    {
        let state = fake.state();
        assert_eq!(
            state.change_lines(),
            [
                r#"PATCH /api/system/settings {"deviceName":"fake-switch","systemContact":"0201234567","systemLocation":"007"}"#
            ]
        );
        assert_eq!(state.get("/system/settings", "", "systemLocation"), "007");
    }
    set(&mut switch, "ports.1", &["description=01"])
        .await
        .unwrap();
    let plan = plan(&mut switch, "ports.1", &["description=1"]).await;
    assert_eq!(plan.diffs().count(), 1);
}

#[tokio::test]
async fn settings_that_are_given_twice_are_refused() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    for assignments in [
        ["priority=8192", "priority=4096"],
        ["priority=8192", "priority=8192"],
    ] {
        let error = switch
            .plan(&changes("stp", &assignments), Consent::default())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("more than once"), "{error}");
    }
    assert!(fake.state().received.is_empty());
}

/// A mode error could come with any HTTP status. The switch gave its reason, so nothing is sent again.
#[tokio::test]
async fn a_refusal_with_a_reason_is_not_repeated_whatever_its_status() {
    for status in [200, 400, 401, 403] {
        let fake = FakeSwitch::start().await;
        fake.state().refusal_status = status;
        fake.state()
            .refuses
            .insert("/system/settings".to_owned(), 6);
        let mut switch = fake.client();
        let error = set(&mut switch, "system", &["systemContact=x"])
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Rejected { code: 6, .. }),
            "{status}: {error}"
        );
        assert_eq!(fake.state().changes().len(), 1, "{status}");
    }
}

/// Two users, or two programs with another `XDG_STATE_HOME`, have memories of their own.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_lock_holds_whatever_the_memory() {
    let fake = FakeSwitch::start().await;
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut first = fake.client_in(one.path());
    let mut second = fake.client_in(two.path());
    let slow = plan(&mut first, "eee.1", &["enable=on"]).await;
    fake.state().job_time = Duration::from_millis(500);
    let plan = plan(&mut second, "system", &["systemContact=x"]).await;
    let other = async {
        while fake.state().changes().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        (
            second.apply(&plan, pending(), |_| {}).await,
            second.save_to_flash(false).await,
        )
    };
    let (made, (changed, saved)) = tokio::join!(first.apply(&slow, pending(), |_| {}), other);
    made.unwrap();
    assert!(matches!(changed, Err(Error::Busy)), "{changed:?}");
    assert!(matches!(saved, Err(Error::Busy)), "{saved:?}");
    second.apply(&plan, pending(), |_| {}).await.unwrap();
}

/// Otherwise another switch would be trusted.
#[tokio::test]
async fn a_damaged_memory_keeps_the_switch_from_being_changed() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let plan = plan(
        &mut fake.client_in(directory.path()),
        "system",
        &["systemContact=x"],
    )
    .await;
    let path = directory.path().join("switch.json");
    std::fs::write(&path, "{").unwrap();
    let mut switch = fake.client_in(directory.path());
    // Reading is fine.
    switch.ports().await.unwrap();
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Damaged { .. }), "{error}");
    let error = switch.save_to_flash(false).await.unwrap_err();
    assert!(matches!(error, Error::Damaged { .. }), "{error}");
    // Also if the configuration has the address, as there is more in the memory.
    let mut switch = fake
        .client_in(directory.path())
        .expecting(SWITCH_MAC.parse().ok());
    let error = switch.apply(&plan, pending(), |_| {}).await.unwrap_err();
    assert!(matches!(error, Error::Damaged { .. }), "{error}");
    assert!(fake.state().changes().is_empty());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{");
    switch.forget_mac().unwrap();
    switch.apply(&plan, pending(), |_| {}).await.unwrap();
}
