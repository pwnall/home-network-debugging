//! Guarded changes, against a fake switch. The Internet has no part in these.

mod support;

use std::future::pending;
use std::net::SocketAddr;
use std::time::Duration;

use serde_json::json;
use support::{FakeSwitch, State, nest_mac};
use tokio::net::TcpListener;
use trendnet_teg3102ws_config::clock::Target;
use trendnet_teg3102ws_config::guard::{ConnectionCheck, UndoReason};
use trendnet_teg3102ws_config::{
    Aftermath, Change, Consent, Error, Guard, Guarded, Plan, Store, Switch, Timing,
};

fn untouched(state: &State) -> bool {
    state.running == state.saved
}

async fn plan(switch: &mut Switch, target: &str, assignment: &str) -> Plan {
    let changes = Change::parse(target, &[assignment]).unwrap();
    switch.plan(&changes, Consent::default()).await.unwrap()
}

/// A guard that only looks at a local address.
fn guard(check: SocketAddr, hold: Duration, grace: Duration) -> Guard {
    Guard {
        hold,
        grace,
        checks: vec![ConnectionCheck::device("somebody", check, None)],
    }
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

const SHORT: Duration = Duration::from_millis(300);
const LONG: Duration = Duration::from_secs(60);

#[tokio::test]
async fn changes_that_do_no_harm_are_kept() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1-2", "enable=on").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |_| {})
        .await
        .unwrap();
    let Guarded::Kept(applied, report) = result else {
        panic!("{result:?}");
    };
    assert_eq!(applied.diffs.len(), 2);
    assert_eq!(report.watched, ["somebody", "the ports of switch"]);
    assert!(
        report.rounds >= 2 && report.failed_rounds == 0,
        "{report:?}"
    );
    let state = fake.state();
    assert_eq!(state.get("/ports/eee", "2", "enable"), true);
    assert_eq!((state.saves, state.logins), (0, 1));
}

#[tokio::test]
async fn changes_that_cut_the_connection_are_undone() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let mut said = Vec::new();
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            said.push(text.to_owned());
            if text.starts_with("changed;") {
                listener.take();
            }
        })
        .await
        .unwrap();
    let Guarded::Undone {
        reason: UndoReason::Harm(why),
        outcome,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert!(why.starts_with("somebody does not work for"), "{why}");
    assert_eq!(switch.unsaved().await.unwrap(), None);
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    assert!(untouched(&fake.state()));
    assert!(
        said.iter()
            .any(|text| text.contains("power cycle") && text.contains("web page")),
        "{said:?}"
    );
}

/// Harm that only the switch can see, as the Internet goes on working over the radio. Returns why the change was
/// undone, and what is still wrong.
async fn harm(target: &str, assignment: &str, harm: impl Fn(&mut State)) -> (String, Vec<String>) {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, target, assignment).await;
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                harm(&mut fake.state());
            }
        })
        .await
        .unwrap();
    let Guarded::Undone {
        reason: UndoReason::Harm(why),
        outcome,
        still_wrong,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert!(outcome.is_good(), "{outcome}");
    assert!(untouched(&fake.state()));
    (why, still_wrong)
}

#[tokio::test]
async fn links_that_are_lost_undo_a_change() {
    let (why, still_wrong) = harm("igmp", "enable=on", |state| state.pull_cable("2")).await;
    assert!(why.contains("port 2 has no link"), "{why}");
    assert!(why.contains("port 2 does not forward"), "{why}");
    // Undoing the change did not help.
    assert!(
        still_wrong.contains(&"port 2 has no link".to_owned()),
        "{still_wrong:?}"
    );
}

#[tokio::test]
async fn units_that_use_their_radio_undo_a_change() {
    let (why, _) = harm("stp", "priority=8192", |state| {
        state.move_device(&nest_mac(3), "1");
    })
    .await;
    assert!(why.contains("devices that were at port 3"), "{why}");
}

#[tokio::test]
async fn errors_at_a_port_undo_a_change() {
    let (why, _) = harm("eee.1", "enable=on", |state| {
        state.errors_per_look.insert(1, 100);
    })
    .await;
    assert!(why.contains("port 1 had 300 frames with errors"), "{why}");
}

#[tokio::test]
async fn a_switch_that_does_not_answer_undoes_a_change() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let undoing = std::cell::Cell::new(0);
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                fake.state().dead = true;
            }
            // It comes back while the change is undone.
            if text.starts_with("cannot undo it yet") {
                undoing.set(undoing.get() + 1);
                fake.state().dead = false;
            }
        })
        .await
        .unwrap();
    let Guarded::Undone { outcome, .. } = result else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    assert_eq!(undoing.get(), 1);
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn harm_that_passes_is_forgiven() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let hold = Duration::from_millis(1500);
    let result = switch
        .apply_guarded(&plan, &guard(address, hold, LONG), pending(), |text| {
            let place = |port: &str| fake.state().move_device(&nest_mac(3), port);
            if text.starts_with("changed;") {
                place("1");
            } else if text.starts_with("none of") {
                place("3");
            }
        })
        .await
        .unwrap();
    let Guarded::Kept(_, report) = result else {
        panic!("{result:?}");
    };
    assert_eq!(report.failed_rounds, 1, "{report:?}");
}

#[tokio::test]
async fn links_that_are_reset_are_not_harm() {
    // Longer than the wait after the change, as a switch can take its time.
    let fake = FakeSwitch::start().await;
    fake.state().reset_looks = 5;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "ports.2", "linkSpeedConf=100M_F").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |_| {})
        .await
        .unwrap();
    assert!(matches!(result, Guarded::Kept(..)), "{result:?}");
}

#[tokio::test]
async fn stopping_undoes_a_change() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1", "enable=on").await;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let mut stop = Some(stop);
    let stopped = async {
        let _ = stopped.await;
    };
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, LONG), stopped, |text| {
            if text.starts_with("changed;") {
                drop(stop.take());
            }
        })
        .await
        .unwrap();
    let Guarded::Undone {
        reason, outcome, ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert_eq!(reason, UndoReason::Stopped);
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn stopping_before_a_change_changes_nothing() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1", "enable=on").await;
    let guard = guard(address, LONG, LONG);
    let result = switch
        .apply_guarded(&plan, &guard, std::future::ready(()), |_| {})
        .await
        .unwrap();
    assert!(
        matches!(
            result,
            Guarded::Undone {
                reason: UndoReason::Stopped,
                outcome: Aftermath::Unchanged,
                ..
            }
        ),
        "{result:?}"
    );
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn a_port_that_is_lost_is_told_after_undoing() {
    let fake = FakeSwitch::start().await;
    fake.state().stays_down.insert("1".to_owned());
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1", "enable=on").await;
    let guard = guard(address, LONG, SHORT);
    let result = switch
        .apply_guarded(&plan, &guard, pending(), |_| {})
        .await
        .unwrap();
    let Guarded::Undone {
        reason: UndoReason::ChangeFailed(why),
        outcome,
        still_wrong,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert_eq!(
        why,
        "port 1 did not come back after the change: its link is down"
    );
    assert!(outcome.is_good(), "{outcome}");
    assert!(
        still_wrong.contains(&"port 1 has no link".to_owned()),
        "{still_wrong:?}"
    );
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn what_comes_back_after_undoing_is_not_still_wrong() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                fake.state().move_device(&nest_mac(3), "1");
            }
            if text.starts_with("after undoing") {
                fake.state().move_device(&nest_mac(3), "3");
            }
        })
        .await
        .unwrap();
    let Guarded::Undone { still_wrong, .. } = result else {
        panic!("{result:?}");
    };
    assert!(still_wrong.is_empty(), "{still_wrong:?}");
}

#[tokio::test]
async fn a_change_that_is_refused_is_an_error() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    fake.state().refuses.insert("/igmp".to_owned(), 6);
    let guard = guard(address, LONG, LONG);
    let error = switch
        .apply_guarded(&plan, &guard, pending(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Rejected { .. }), "{error}");
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged));
    assert!(untouched(&fake.state()));
}

/// Reset one after the other, the ports of the Nest units would all be gone for minutes before anybody looks.
#[tokio::test]
async fn harm_after_a_step_keeps_the_next_port_from_being_touched() {
    let fake = FakeSwitch::start().await;
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1-4", "enable=on").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text == "waiting until port 1 is back" {
                listener.take();
                let mut state = fake.state();
                state.pull_cable("9");
                state.move_device(&nest_mac(3), "1");
            }
        })
        .await
        .unwrap();
    let Guarded::Undone {
        reason: UndoReason::Harm(why),
        outcome,
        still_wrong,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    // Not the connection, as another test can get the port that was closed.
    for text in ["port 9 has no link", "devices that were at port 3"] {
        assert!(why.contains(text), "{text}: {why}");
        assert!(
            still_wrong.iter().any(|wrong| wrong.contains(text)),
            "{text}: {still_wrong:?}"
        );
    }
    assert!(outcome.is_good(), "{outcome}");
    let state = fake.state();
    assert_eq!(
        state.change_lines(),
        [true, false]
            .map(|on| format!(r#"PATCH /api/ports/eee_extended [{{"enable":{on},"portNo":1}}]"#))
    );
    assert!(untouched(&state));
}

#[tokio::test]
async fn harm_after_a_step_that_passes_is_waited_for() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.1-2", "enable=on").await;
    let seen = std::cell::Cell::new(0);
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |text| {
            if text == "waiting until port 1 is back" {
                fake.state().move_device(&nest_mac(3), "1");
            }
            if text.starts_with("none of the Google devices") {
                seen.set(seen.get() + 1);
                // Nothing else was touched so far.
                assert_eq!(fake.state().changes().len(), 1);
                fake.state().move_device(&nest_mac(3), "3");
            }
        })
        .await
        .unwrap();
    assert!(matches!(result, Guarded::Kept(..)), "{result:?}");
    assert_eq!((seen.get(), fake.state().changes().len()), (1, 2));
}

/// Undoing resets the link once more, and turns EEE on again.
#[tokio::test]
async fn what_gets_better_is_not_harm() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    fake.state().set("/ports/eee", "1", "enable", json!(true));
    let plan = plan(&mut switch, "eee.1", "enable=off").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |text| {
            if text.starts_with("changed;") {
                let mut state = fake.state();
                // Somebody turns on a television, and another link gets faster.
                state.plug_in("5", "1G");
                state.plug_in("2", "2_5G");
            }
        })
        .await
        .unwrap();
    let Guarded::Kept(_, report) = result else {
        panic!("{result:?}");
    };
    assert_eq!(report.failed_rounds, 0, "{report:?}");
}

/// Somebody turns off a device at a port that the change has nothing to do with.
#[tokio::test]
async fn what_is_not_because_of_the_change_is_not_harm() {
    for (target, kept, grace) in [("eee.1", true, LONG), ("igmp", false, SHORT)] {
        let fake = FakeSwitch::start().await;
        fake.state().plug_in("5", "1G");
        let (_listener, address) = listener().await;
        let mut switch = fake.client();
        let plan = plan(&mut switch, target, "enable=on").await;
        let result = switch
            .apply_guarded(&plan, &guard(address, SHORT, grace), pending(), |text| {
                if text.starts_with("changed;") {
                    fake.state().pull_cable("5");
                }
            })
            .await
            .unwrap();
        assert_eq!(matches!(result, Guarded::Kept(..)), kept, "{result:?}");
    }
}

/// One good look at the end says nothing about a link that comes and goes.
#[tokio::test]
async fn links_that_come_and_go_undo_a_change() {
    let (why, _) = harm_at_length("eee.2", |state| {
        state.flaps = Some(("2".to_owned(), 0));
    })
    .await;
    assert!(why.contains("port 2 has no link"), "{why}");
    assert!(why.contains("comes and goes"), "{why}");
}

/// Errors at each look, and never so many at once that they stand out.
#[tokio::test]
async fn a_few_errors_again_and_again_undo_a_change() {
    let (why, _) = harm_at_length("eee.1", |state| {
        state.errors_per_look.insert(1, 10);
    })
    .await;
    assert!(why.contains("port 1 had"), "{why}");
}

/// A cable that was as bad before. If the uptime goes along with the clock, it does not tell how long.
#[tokio::test]
async fn usual_errors_stay_usual_after_the_clock_was_set() {
    let fake = FakeSwitch::start().await;
    {
        let mut state = fake.state();
        state.uptime_follows_clock = true;
        state.uptime_base = 1000;
        state.errors.insert(1, 1_000_000);
        state.errors_per_look.insert(1, 10);
    }
    let directory = tempfile::tempdir().unwrap();
    let (_listener, address) = listener().await;
    let mut switch = fake.client_in(directory.path());
    let clock = switch.plan_clock(&Target::now().unwrap()).await.unwrap();
    let done = switch.set_clock(&clock, |_| {}).await.unwrap();
    assert!(done.notes[0].contains("uptime"), "{:?}", done.notes);
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |_| {})
        .await
        .unwrap();
    assert!(matches!(result, Guarded::Kept(..)), "{result:?}");
}

/// Harm that is never there for as long as the grace.
async fn harm_at_length(target: &str, harm: impl Fn(&mut State)) -> (String, u32) {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, target, "enable=on").await;
    let guard = guard(address, LONG, LONG);
    let result = switch
        .apply_guarded(&plan, &guard, pending(), |text| {
            if text.starts_with("changed;") {
                harm(&mut fake.state());
            }
            if text.starts_with("undoing") {
                let mut state = fake.state();
                state.flaps = None;
                state.errors_per_look.clear();
            }
        })
        .await
        .unwrap();
    let Guarded::Undone {
        reason: UndoReason::Harm(why),
        outcome,
        report,
        ..
    } = result
    else {
        panic!("{result:?}");
    };
    assert!(outcome.is_good(), "{outcome}");
    assert!(untouched(&fake.state()));
    (why, report.failed_rounds)
}

/// With --hold 0, one good look would be enough, and a switch in trouble would be asked without a pause.
#[tokio::test]
async fn short_watches_are_still_watches() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut timing = Timing::for_tests();
    timing.guard_poll = Duration::from_millis(150);
    timing.guard_settle = Duration::from_millis(400);
    let mut switch = Switch::with_timing("switch", fake.route(), Some(FakeSwitch::login()), timing)
        .unwrap()
        .allow_changes();
    let none = guard(address, Duration::ZERO, SHORT);
    let plan_on = plan(&mut switch, "igmp", "enable=on").await;
    let result = switch
        .apply_guarded(&plan_on, &none, pending(), |_| {})
        .await
        .unwrap();
    let Guarded::Kept(_, report) = result else {
        panic!("{result:?}");
    };
    // For as long as everything has to be good.
    assert!((2..=4).contains(&report.rounds), "{report:?}");

    let plan_off = plan(&mut switch, "igmp", "enable=off").await;
    let result = switch
        .apply_guarded(&plan_off, &none, pending(), |text| {
            if text.starts_with("changed;") {
                fake.state().pull_cable("2");
            }
        })
        .await
        .unwrap();
    let Guarded::Undone { report, .. } = result else {
        panic!("{result:?}");
    };
    // The grace is 300 ms.
    assert!(report.rounds <= 3, "{report:?}");
}

#[tokio::test]
async fn a_change_that_is_gone_at_the_end_is_not_kept() {
    for restarts in [true, false] {
        let fake = FakeSwitch::start().await;
        let directory = tempfile::tempdir().unwrap();
        let (_listener, address) = listener().await;
        let mut switch = fake.client_in(directory.path());
        let plan = plan(&mut switch, "igmp", "enable=on").await;
        let result = switch
            .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |text| {
                if text.starts_with("changed;") {
                    let mut state = fake.state();
                    if restarts {
                        // The change makes the switch restart, or somebody pulls the plug.
                        state.power_cycle();
                    } else {
                        state.set("/igmp", "", "enable", json!(false));
                    }
                }
            })
            .await
            .unwrap();
        let Guarded::Undone {
            reason: UndoReason::Gone(why),
            outcome,
            ..
        } = result
        else {
            panic!("{result:?}");
        };
        let text = if restarts {
            "restarted"
        } else {
            "not in effect any more: igmp.enable: true -> false"
        };
        assert!(why.contains(text), "{why}");
        assert_eq!(outcome, Aftermath::Unchanged);
        assert_eq!(switch.unsaved().await.unwrap(), None);
    }
}

/// A job that nobody heard of again is made while the guard is still there.
#[tokio::test]
async fn jobs_that_end_very_late_are_undone() {
    let fake = FakeSwitch::start().await;
    fake.state().job_without_file = true;
    fake.state().job_time = Duration::from_secs(1000);
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "eee.2", "enable=on").await;
    let waited = std::cell::Cell::new(0);
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |text| {
            if text.starts_with("cannot undo it yet") {
                assert!(text.contains("may still make it"), "{text}");
                waited.set(waited.get() + 1);
                if waited.get() == 2 {
                    fake.state().finish_jobs();
                }
            }
        })
        .await
        .unwrap();
    let Guarded::Undone { outcome, .. } = result else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    assert_eq!(waited.get(), 2);
    assert!(untouched(&fake.state()));
}

/// A switch that is starting, or that has too many sessions, may say that to a password that is right.
#[tokio::test]
async fn one_refused_login_does_not_keep_a_change_from_being_undone() {
    for answer in [
        (403, None),
        (401, None),
        (401, Some(2603)),
        (400, Some(2607)),
        (500, None),
    ] {
        let fake = FakeSwitch::start().await;
        let directory = tempfile::tempdir().unwrap();
        let (listener, address) = listener().await;
        let mut listener = Some(listener);
        let mut switch = fake.client_in(directory.path());
        let plan = plan(&mut switch, "igmp", "enable=on").await;
        let result = switch
            .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
                if text.starts_with("changed;") {
                    listener.take();
                }
                if text.starts_with("undoing") {
                    let mut state = fake.state();
                    state.expire_sessions();
                    state.login_answers = [answer, answer].into();
                }
            })
            .await
            .unwrap();
        let Guarded::Undone { outcome, .. } = result else {
            panic!("{result:?}");
        };
        assert!(
            matches!(outcome, Aftermath::RolledBack { .. }),
            "{answer:?}: {outcome}"
        );
        let state = fake.state();
        assert!(untouched(&state), "{answer:?}");
        assert_eq!(state.logins, 4, "{answer:?}");
        let store = Store::open(directory.path(), "switch").unwrap();
        let memory = store.load().unwrap();
        assert_eq!((memory.rejected, memory.doubted), (None, None));
    }
}

#[tokio::test]
async fn a_password_that_stopped_working_is_tried_three_times_for_undoing() {
    let fake = FakeSwitch::start().await;
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let guard = guard(address, LONG, SHORT);
    let run = switch.apply_guarded(&plan, &guard, pending(), |text| {
        if text.starts_with("changed;") {
            listener.take();
        }
        if text.starts_with("undoing") {
            let mut state = fake.state();
            state.expire_sessions();
            state.password = "another".to_owned();
        }
    });
    let enough = async {
        while fake.state().logins < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    tokio::select! {
        // It would go on for 10 seconds.
        result = run => drop(result),
        () = enough => {}
    }
    let state = fake.state();
    assert_eq!(state.logins, 4);
    assert!(!state.locked);
}

/// It is meant, and nothing can be said about paths then.
#[tokio::test]
async fn turning_spanning_tree_off_can_be_kept() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let changes = Change::parse("stp", &["enable=off"]).unwrap();
    let consent = Consent {
        danger: true,
        ..Consent::default()
    };
    let plan = switch.plan(&changes, consent).await.unwrap();
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |_| {})
        .await
        .unwrap();
    assert!(matches!(result, Guarded::Kept(..)), "{result:?}");
    // Harm is still noticed.
    let plan = {
        let changes = Change::parse("stp", &["enable=on"]).unwrap();
        switch.plan(&changes, consent).await.unwrap()
    };
    switch.apply(&plan, pending(), |_| {}).await.unwrap();
    let plan = switch
        .plan(&Change::parse("stp", &["enable=off"]).unwrap(), consent)
        .await
        .unwrap();
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                fake.state().move_device(&nest_mac(3), "1");
            }
        })
        .await
        .unwrap();
    assert!(
        matches!(
            &result,
            Guarded::Undone {
                reason: UndoReason::Harm(_),
                ..
            }
        ),
        "{result:?}"
    );
    assert!(untouched(&fake.state()));
}

/// Until the change is kept or undone, it is written down, in case this program ends.
#[tokio::test]
async fn what_is_guarded_is_written_down() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let store = Store::open(directory.path(), "switch").unwrap();
    let written = |store: &Store| store.load().unwrap().unfinished.map(|left| left.list());
    let seen = std::cell::RefCell::new(Vec::new());
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            seen.borrow_mut().push(written(&store));
            if text.starts_with("changed;") {
                listener.take();
            }
        })
        .await
        .unwrap();
    assert!(matches!(result, Guarded::Undone { .. }), "{result:?}");
    let wanted = Some(vec!["igmp.enable: false -> true".to_owned()]);
    assert!(seen.borrow().iter().all(|left| *left == wanted), "{seen:?}");
    assert_eq!(written(&store), None);
}

#[tokio::test]
async fn undoing_goes_on_until_it_works() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "ports.1", "description=x").await;
    let tries = std::cell::Cell::new(0);
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                fake.state().pull_cable("2");
                fake.state().refuses.insert("/ports".to_owned(), 6);
            }
            if text.starts_with("cannot undo it yet") {
                tries.set(tries.get() + 1);
                if tries.get() == 3 {
                    fake.state().refuses.clear();
                }
            }
        })
        .await
        .unwrap();
    let Guarded::Undone { outcome, .. } = result else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn undoing_that_is_refused_ends_and_is_told() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let (_listener, address) = listener().await;
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "ports.1", "description=x").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                fake.state().pull_cable("2");
                fake.state().refuses.insert("/ports".to_owned(), 6);
            }
        })
        .await
        .unwrap();
    let Guarded::Undone { outcome, .. } = result else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::LeftChanged(_)), "{outcome}");
    assert!(switch.unsaved().await.unwrap().is_some());
}

/// The hold is as long as a session, and a login may not be possible when the change has to be undone.
#[tokio::test]
async fn undoing_needs_no_login_even_after_the_session_s_time() {
    let fake = FakeSwitch::start().await;
    fake.state().timeout = json!(1);
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let grace = Duration::from_millis(2500);
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, grace), pending(), |text| {
            if text.starts_with("changed;") {
                // Another program locks all logins with a wrong password.
                fake.state().locked = true;
                listener.take();
            }
        })
        .await
        .unwrap();
    let Guarded::Undone { outcome, .. } = result else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    let state = fake.state();
    assert!(untouched(&state));
    assert_eq!(state.logins, 1);
}

#[tokio::test]
async fn undoing_logs_in_if_the_session_is_gone() {
    let fake = FakeSwitch::start().await;
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                listener.take();
            }
            if text.starts_with("undoing") {
                fake.state().expire_sessions();
            }
        })
        .await
        .unwrap();
    assert!(
        matches!(&result, Guarded::Undone { outcome, .. } if outcome.is_good()),
        "{result:?}"
    );
    assert!(untouched(&fake.state()));
    assert_eq!(fake.state().logins, 2);
}

#[tokio::test]
async fn nothing_is_saved_while_a_change_is_guarded() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let (_listener, address) = listener().await;
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let store = Store::open(directory.path(), "switch").unwrap();
    let mut other = fake.client_in(directory.path());
    let guarded = {
        let guard = guard(address, Duration::from_millis(1500), LONG);
        async move { switch.apply_guarded(&plan, &guard, pending(), |_| {}).await }
    };
    let save = async {
        fake.wait_until("/igmp", "", "enable", &json!(true)).await;
        assert!(store.lock_writer().is_err());
        other.save_to_flash(false).await
    };
    let (guarded, saved) = tokio::join!(guarded, save);
    assert!(matches!(saved, Err(Error::Busy)));
    assert!(matches!(guarded, Ok(Guarded::Kept(..))));
    assert_eq!(fake.state().saves, 0);
    other.save_to_flash(false).await.unwrap();
    assert_eq!(fake.state().saves, 1);
}

/// Why the messages warn of the web page: it makes a guarded change permanent.
#[tokio::test]
async fn the_web_page_saves_guarded_changes() {
    let fake = FakeSwitch::start().await;
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                fake.state().web_page_saves();
                listener.take();
            }
        })
        .await
        .unwrap();
    assert!(matches!(&result, Guarded::Undone { outcome, .. } if outcome.is_good()));
    let mut state = fake.state();
    assert_eq!(state.get("/igmp", "", "enable"), false);
    state.power_cycle();
    assert_eq!(state.get("/igmp", "", "enable"), true);
}

#[cfg(unix)]
#[tokio::test]
async fn a_memory_that_cannot_be_written_does_not_end_the_guard() {
    use std::os::unix::fs::PermissionsExt;
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let allow = |mode| {
        std::fs::set_permissions(directory.path(), PermissionsExt::from_mode(mode)).unwrap();
    };
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client_in(directory.path());
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changing") {
                allow(0o500);
            }
            if text.starts_with("changed;") {
                listener.take();
            }
        })
        .await;
    allow(0o700);
    let Ok(Guarded::Undone { outcome, .. }) = result else {
        panic!("{result:?}");
    };
    assert!(matches!(outcome, Aftermath::RolledBack { .. }), "{outcome}");
    assert!(untouched(&fake.state()));
}

/// Somebody moves a cable while a change is guarded.
#[tokio::test]
async fn another_switch_does_not_get_the_old_settings() {
    let fake = FakeSwitch::start().await;
    let (listener, address) = listener().await;
    let mut listener = Some(listener);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let tries = std::cell::Cell::new(0);
    let result = switch
        .apply_guarded(&plan, &guard(address, LONG, SHORT), pending(), |text| {
            if text.starts_with("changed;") {
                listener.take();
                fake.state().mac = support::OTHER_SWITCH_MAC.to_owned();
            }
            if text.starts_with("cannot undo it yet") {
                assert!(text.contains("another switch"), "{text}");
                tries.set(tries.get() + 1);
                assert_eq!(fake.state().changes().len(), 1);
                if tries.get() == 3 {
                    fake.state().mac = support::SWITCH_MAC.to_owned();
                }
            }
        })
        .await
        .unwrap();
    assert!(
        matches!(&result, Guarded::Undone { outcome, .. } if outcome.is_good()),
        "{result:?}"
    );
    assert!(untouched(&fake.state()));
}

#[tokio::test]
async fn checks_that_never_worked_are_not_watched() {
    let fake = FakeSwitch::start().await;
    let (listener, address) = listener().await;
    drop(listener);
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    let mut said = Vec::new();
    let result = switch
        .apply_guarded(&plan, &guard(address, SHORT, LONG), pending(), |text| {
            said.push(text.to_owned());
        })
        .await
        .unwrap();
    let Guarded::Kept(_, report) = result else {
        panic!("{result:?}");
    };
    assert_eq!(said[0], "somebody does not work, so it is not watched");
    // The switch itself is left.
    assert_eq!(report.watched, ["the ports of switch"]);
}

#[tokio::test]
async fn a_switch_that_cannot_be_read_is_not_changed() {
    let fake = FakeSwitch::start().await;
    let (_listener, address) = listener().await;
    let mut switch = fake.client();
    let plan = plan(&mut switch, "igmp", "enable=on").await;
    fake.state().dead = true;
    let guard = guard(address, SHORT, SHORT);
    let error = switch
        .apply_guarded(&plan, &guard, pending(), |_| {})
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Http { .. }), "{error}");
    assert!(fake.state().changes().is_empty());
}
