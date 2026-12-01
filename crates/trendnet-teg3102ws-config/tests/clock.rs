//! The clock, against a fake switch.

mod support;

use std::future::pending;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use support::{FakeSwitch, OTHER_SWITCH_MAC, State, YEAR_2000};
use trendnet_teg3102ws_config::clock::{ClockSet, Target, parse_time};
use trendnet_teg3102ws_config::monitor::{Interval, Sample};
use trendnet_teg3102ws_config::status::{LogKind, Wide};
use trendnet_teg3102ws_config::{
    Aftermath, Change, Consent, Error, Result, Risk, Store, Switch, Timing,
};

const PATH: &str = "/system/settings/time";

/// What time it is by this computer.
fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs()
}

/// Whether two times are the same, but for the time that a test takes.
fn close(one: u64, other: u64) -> bool {
    one.abs_diff(other) <= 4
}

async fn set(switch: &mut Switch) -> Result<ClockSet> {
    set_while(switch, |_| {}).await
}

/// Sets the clock, and does something right before that is sent.
async fn set_while(switch: &mut Switch, progress: impl FnMut(&str)) -> Result<ClockSet> {
    let plan = switch.plan_clock(&Target::now()?).await?;
    switch.set_clock(&plan, progress).await
}

/// Waits for the beginning of a second, so that a clock that is set then is not off by a part of one.
async fn second_begins() {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let left = Duration::from_secs(1) - Duration::from_nanos(u64::from(since.subsec_nanos()));
    tokio::time::sleep(left + Duration::from_millis(5)).await;
}

/// The number of changes, and of logins.
fn sent(fake: &FakeSwitch) -> (usize, u32) {
    let state = fake.state();
    (state.changes().len(), state.logins)
}

/// Whether neither the clock nor anything else was changed.
fn untouched(state: &State) -> bool {
    state.running == state.saved && !close(state.clock(), now())
}

fn diffs(shown: &[trendnet_teg3102ws_config::settings::Diff]) -> Vec<String> {
    shown.iter().map(ToString::to_string).collect()
}

#[tokio::test]
async fn the_clock_is_read_and_compared() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    switch.system().await.unwrap();
    let clock = switch.clock().await.unwrap();
    assert!(!clock.is_set);
    assert!(close(clock.unix_time, YEAR_2000 + 100_000));
    assert!(
        clock.text.starts_with("2000-01-02T03:4") && clock.text.ends_with("+00:00"),
        "{clock:?}"
    );
    assert_eq!(
        (clock.zone.as_deref(), clock.sntp),
        (Some("+00:00"), Some(false))
    );
    let ahead = (YEAR_2000 + 100_000) as f64 - now() as f64;
    assert!((clock.ahead_s - ahead).abs() < 3.0, "{clock:?}");
    // Half a second, and half the time of the request.
    assert!((0.5..1.5).contains(&clock.uncertainty_s), "{clock:?}");

    // In a zone, it is still the same time.
    fake.state().set_clock(now());
    fake.state().set(PATH, "", "sntpTimeZone", json!("+05:30"));
    let clock = switch.clock().await.unwrap();
    assert!(clock.is_set && close(clock.unix_time, now()), "{clock:?}");
    assert!(
        clock.ahead_s.abs() <= clock.uncertainty_s + 1.0,
        "{clock:?}"
    );
    assert!(clock.text.ends_with("+05:30"), "{clock:?}");
    // It goes on.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let later = switch.clock().await.unwrap();
    assert!(later.unix_time > clock.unix_time);
    // Only reading was needed.
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn a_switch_that_does_not_tell_the_time_is_an_error() {
    let fake = FakeSwitch::start().await;
    fake.state().odd_names.insert(PATH.to_owned());
    let error = fake.reader().clock().await.unwrap_err();
    assert!(matches!(error, Error::Answer { .. }), "{error}");
}

#[tokio::test]
async fn the_clock_is_set_like_the_web_page_does() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let target = Target::now().unwrap();
    let plan = switch.plan_clock(&target).await.unwrap();
    assert!(!plan.is_empty());
    assert_eq!(plan.risk, Risk::Inert);
    assert!(close(plan.clock.unix_time, YEAR_2000 + 100_000));
    assert!(close(parse_time(&plan.time).unwrap(), now()));
    assert_eq!(diffs(&plan.diffs), ["time.timezone_state: 0 -> 1"]);
    assert!(plan.notes[0].contains("sessions"), "{:?}", plan.notes);
    assert!(fake.state().changes().is_empty());
    // Whatever the time between the plan and the change.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let mut said = Vec::new();
    let done = switch
        .set_clock(&plan, |text| said.push(text.to_owned()))
        .await
        .unwrap();
    assert_eq!(said, ["setting the clock"]);
    assert!(done.sent && done.clock.is_set && !done.before.is_set);
    assert!(
        done.clock.ahead_s.abs() <= done.clock.uncertainty_s + 1.0,
        "{done:?}"
    );
    assert_eq!(diffs(&done.diffs), ["time.timezone_state: 0 -> 1"]);
    assert!(done.notes.is_empty(), "{:?}", done.notes);
    {
        let state = fake.state();
        assert!(close(state.clock(), now()));
        let changes = state.changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].line(), "PATCH /api/system/settings/time");
        let mut body = changes[0].body.clone();
        let time = body["manualTime"].take();
        let time = time.as_str().unwrap();
        assert!(close(parse_time(time).unwrap(), now()), "{time}");
        assert!(time.len() == 25 && time.ends_with("+00:00"), "{time}");
        assert_eq!(
            body,
            json!({"sntpEnable": false, "sntpTimeZone": "+00:00", "timezone_state": 1, "timezone_idx": 0,
                "manualTime": null})
        );
        assert_eq!(state.logins, 1);
        assert_eq!(state.saves, 0);
    }
    // A power cycle brings the settings back that came along, but for the clock.
    let unsaved = switch.unsaved().await.unwrap().unwrap();
    assert_eq!(unsaved.list(), ["time.timezone_state: 0 -> 1"]);
    let status = switch.system().await.unwrap();
    assert!(!status.clock.unwrap().contains("2000"));
}

/// A time that is sent has no parts of seconds. In the middle of one, it would be ahead or behind.
#[tokio::test]
async fn the_clock_is_set_when_a_second_begins() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    switch.system().await.unwrap();
    second_begins().await;
    tokio::time::sleep(Duration::from_millis(550)).await;
    let done = set(&mut switch).await.unwrap();
    // The second that began counts as its middle, so this is half a second, less the time that it took.
    assert!(done.clock.ahead_s <= 0.55, "{done:?}");
}

#[tokio::test]
async fn any_time_can_be_set() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let target = Target::at(2_000_000_000).unwrap();
    let plan = switch.plan_clock(&target).await.unwrap();
    let done = switch.set_clock(&plan, |_| {}).await.unwrap();
    assert!(close(fake.state().clock(), 2_000_000_000));
    assert!(done.clock.text.starts_with("2033-05-18T03:33:2"));
}

#[tokio::test]
async fn a_clock_that_is_right_is_left_alone() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    set(&mut switch).await.unwrap();
    for _ in 0..3 {
        let again = set(&mut switch).await.unwrap();
        assert!(!again.sent && again.diffs.is_empty());
        let plan = switch.plan_clock(&Target::now().unwrap()).await.unwrap();
        assert!(plan.is_empty());
    }
    assert_eq!(fake.state().changes().len(), 1);
    // How the web page shows the zone is not a reason.
    fake.state().set(PATH, "", "timezone_state", json!(2));
    assert!(!set(&mut switch).await.unwrap().sent);
    // A few seconds are.
    fake.state().set_clock(now() - 5);
    assert!(set(&mut switch).await.unwrap().sent);
    assert!(close(fake.state().clock(), now()));
}

/// The zone and the servers are somebody's choice, so their change is announced.
#[tokio::test]
async fn zones_and_time_servers_that_change_are_told_before() {
    let fake = FakeSwitch::start().await;
    {
        let mut state = fake.state();
        for (name, value) in [
            ("sntpEnable", json!(true)),
            ("sntpServer", json!("192.0.2.7")),
            ("sntpPort", json!(123)),
            ("sntpTimeZone", json!("-05:00")),
            ("timezone_state", json!(2)),
            ("timezone_idx", json!(17)),
            ("daylightSavingEnable", json!(true)),
            ("daylightSavingStartTime", json!("Second-Sun-Mar,02:00")),
        ] {
            state.set(PATH, "", name, value);
        }
        state.set_clock(now());
    }
    let before = fake.state().running.clone();
    let mut switch = fake.client();
    let plan = switch.plan_clock(&Target::now().unwrap()).await.unwrap();
    let expected = [
        "time.sntpEnable: true -> false",
        "time.sntpTimeZone: \"-05:00\" -> \"+00:00\"",
        "time.timezone_state: 2 -> 1",
        "time.timezone_idx: 17 -> 0",
    ];
    assert!(!plan.is_empty());
    assert_eq!(diffs(&plan.diffs), expected);
    for text in ["SNTP", "-05:00 to +00:00"] {
        assert!(
            plan.notes.iter().any(|note| note.contains(text)),
            "{text}: {:?}",
            plan.notes
        );
    }
    let done = set(&mut switch).await.unwrap();
    assert_eq!(done.diffs.len(), 4);
    // The others are left alone.
    let state = fake.state();
    for name in [
        "sntpServer",
        "sntpPort",
        "daylightSavingEnable",
        "daylightSavingStartTime",
    ] {
        assert_eq!(state.get(PATH, "", name), before[PATH][name], "{name}");
    }
    assert!(close(state.clock(), now()));
}

#[tokio::test]
async fn clients_that_may_only_read_do_not_set_clocks() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.reader();
    let error = set(&mut switch).await.unwrap_err();
    assert!(matches!(error, Error::ReadOnly { .. }), "{error}");
    let state = fake.state();
    assert!(state.changes().is_empty() && untouched(&state));
}

#[tokio::test]
async fn the_clock_of_another_switch_is_not_set() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let target = Target::now().unwrap();
    let plan = switch.plan_clock(&target).await.unwrap();
    fake.state().mac = OTHER_SWITCH_MAC.to_owned();
    for error in [
        switch.set_clock(&plan, |_| {}).await.unwrap_err(),
        switch.plan_clock(&target).await.unwrap_err(),
        // A client that did not see the first one.
        fake.client().set_clock(&plan, |_| {}).await.unwrap_err(),
    ] {
        assert!(matches!(error, Error::WrongSwitch { .. }), "{error}");
    }
    assert!(fake.state().changes().is_empty());
}

/// Somebody changes something between the plan and the change.
#[tokio::test]
async fn what_the_plan_did_not_show_is_not_changed() {
    type Case = (bool, fn(&mut State), &'static [&'static str]);
    let cases: &[Case] = &[
        (
            false,
            |state| {
                state.set(PATH, "", "sntpEnable", json!(true));
                state.set(PATH, "", "sntpTimeZone", json!("-05:00"));
            },
            &["sntpEnable", "sntpTimeZone"],
        ),
        // Also if it was right, so that there was nothing to do.
        (
            true,
            |state| state.set(PATH, "", "sntpEnable", json!(true)),
            &["sntpEnable"],
        ),
        (true, |state| state.set_clock(YEAR_2000), &["manualTime"]),
        // What a clock that goes back does was not told.
        (
            false,
            |state| state.set_clock(now() + 100_000),
            &["manualTime"],
        ),
    ];
    for (is_right, change, names) in cases {
        let fake = FakeSwitch::start().await;
        let mut switch = fake.client();
        if *is_right {
            set(&mut switch).await.unwrap();
        }
        let plan = switch.plan_clock(&Target::now().unwrap()).await.unwrap();
        assert_eq!(plan.is_empty(), *is_right);
        change(&mut fake.state());
        let old = fake.state().running.clone();
        let clock = fake.state().clock();
        let sent = fake.state().changes().len();
        let error = switch.set_clock(&plan, |_| {}).await.unwrap_err();
        let Error::Outdated { diffs } = &error else {
            panic!("{error}");
        };
        let changed: Vec<_> = diffs.iter().map(|diff| &diff.key.name).collect();
        assert_eq!(changed, *names);
        let state = fake.state();
        assert_eq!(state.changes().len(), sent);
        assert!(state.running == old && close(state.clock(), clock));
    }
}

/// The plan need not be of the same moment.
#[tokio::test]
async fn clocks_that_go_on_do_not_outdate_a_plan() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let right = switch.plan_clock(&Target::now().unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert!(switch.set_clock(&right, |_| {}).await.unwrap().sent);
    let empty = switch.plan_clock(&Target::now().unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert!(!switch.set_clock(&empty, |_| {}).await.unwrap().sent);
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn one_run_changes_a_switch_at_a_time() {
    let fake = FakeSwitch::start().await;
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(directory.path(), "switch").unwrap();
    let mut switch = fake.client_in(directory.path());
    let lock = store.lock_writer().unwrap();
    let error = set(&mut switch).await.unwrap_err();
    assert!(matches!(error, Error::Busy), "{error}");
    drop(lock);
    // A run that ended in the middle comes first. If the uptime goes along with the clock, it could not be told any
    // more whether the switch restarted since then.
    store
        .update(|memory| {
            let mut left = trendnet_teg3102ws_config::store::Unsaved {
                unix_time: now(),
                ..Default::default()
            };
            left.others.insert("something".to_owned());
            memory.unfinished = Some(left);
        })
        .unwrap();
    let error = set(&mut switch).await.unwrap_err();
    assert!(matches!(error, Error::Unfinished { .. }), "{error}");
    assert!(fake.state().changes().is_empty());
}

#[tokio::test]
async fn a_clock_that_is_ignored_is_noticed() {
    let fake = FakeSwitch::start().await;
    fake.state().lies.insert(PATH.to_owned());
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let error = set(&mut switch).await.unwrap_err();
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged), "{error}");
    let Error::NotApplied { wrong, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(wrong.len(), 1);
    assert_eq!(wrong[0].key.name, "manualTime");
    let found = wrong[0].after.as_ref().and_then(Value::as_str).unwrap();
    assert!(found.starts_with("2000-01-02"), "{found}");
    assert!(error.to_string().contains("did not keep"), "{error}");
    assert_eq!(fake.state().changes().len(), 1);
    assert!(untouched(&fake.state()));
    assert_eq!(switch.unsaved().await.unwrap(), None);

    // It can also take everything but the time.
    fake.state().lies.clear();
    fake.state().ignores_time = true;
    let error = set(&mut switch).await.unwrap_err();
    assert!(matches!(error, Error::NotApplied { .. }), "{error}");
    let Some(Aftermath::LeftChanged(left)) = error.aftermath() else {
        panic!("{error}");
    };
    assert_eq!(diffs(left), ["time.timezone_state: 0 -> 1"]);
    // That is not in the flash, whatever it is worth.
    assert!(switch.unsaved().await.unwrap().is_some());

    // Or everything but the zone.
    {
        let mut state = fake.state();
        state.ignores_time = false;
        state.ignores_zone = true;
        state.set(PATH, "", "sntpTimeZone", json!("+01:00"));
    }
    let error = set(&mut switch).await.unwrap_err();
    let Error::NotApplied { wrong, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(
        diffs(wrong),
        ["time.sntpTimeZone: \"+00:00\" -> \"+01:00\""]
    );
}

/// A clock that is off by little is as close to where it should be as one that was set.
#[tokio::test]
async fn a_small_correction_that_is_ignored_is_noticed() {
    let tests = [-4, -3, -2, 2, 3, 4].map(|ahead| tokio::spawn(small_correction(ahead)));
    for test in tests {
        test.await.unwrap();
    }
}

async fn small_correction(ahead: i64) {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    set(&mut switch).await.unwrap();
    second_begins().await;
    let wrong = || now().saturating_add_signed(ahead);
    fake.state().set_clock(wrong());
    fake.state().lies.insert(PATH.to_owned());
    let error = set(&mut switch).await.unwrap_err();
    assert!(
        matches!(error, Error::NotApplied { .. }),
        "{ahead}: {error}"
    );
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged), "{error}");
    assert_eq!(fake.state().changes().len(), 2, "{ahead}");

    // A session that had ended is another way to do nothing.
    fake.state().lies.clear();
    second_begins().await;
    fake.state().set_clock(wrong());
    let error = set_while(&mut switch, |_| fake.state().expire_sessions())
        .await
        .unwrap_err();
    assert!(error.reason().contains("session"), "{ahead}: {error}");
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged), "{error}");

    // It is worth setting, and one that is set is not mistaken for that. On a busy computer, that can take longer.
    let mut timing = Timing::for_tests();
    timing.read_back_limit = Duration::from_secs(4);
    let mut switch = Switch::with_timing("switch", fake.route(), Some(FakeSwitch::login()), timing)
        .unwrap()
        .allow_changes();
    second_begins().await;
    fake.state().set_clock(wrong());
    let done = set(&mut switch).await.unwrap();
    assert!(done.sent && done.notes.is_empty(), "{ahead}: {done:?}");
    assert!(!set(&mut switch).await.unwrap().sent, "{ahead}");
}

#[tokio::test]
async fn a_refused_clock_is_told() {
    let fake = FakeSwitch::start().await;
    fake.state().refuses.insert(PATH.to_owned(), 1823);
    let mut switch = fake.client();
    let error = set(&mut switch).await.unwrap_err();
    assert!(
        matches!(
            error,
            Error::Rejected {
                code: 1823,
                outcome: Aftermath::Unchanged,
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(fake.state().changes().len(), 1);
    assert!(untouched(&fake.state()));
    fake.state().forbids.insert(PATH.to_owned());
    let error = set(&mut switch).await.unwrap_err();
    assert!(error.reason().contains("does not let"), "{error}");
}

#[tokio::test]
async fn other_changes_at_the_same_time_are_errors() {
    for (name, value) in [
        ("daylightSavingEnable", json!(true)),
        ("sntpServer", json!("192.0.2.9")),
        ("sntpPort2", json!(123)),
    ] {
        let fake = FakeSwitch::start().await;
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        fake.state().collateral = Some((PATH.to_owned(), String::new(), name.to_owned(), value));
        let error = set(&mut switch).await.unwrap_err();
        let Error::Unasked { diffs, .. } = &error else {
            panic!("{error}");
        };
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].key.name, name);
        // It also tells that the clock is set.
        let Some(Aftermath::LeftChanged(left)) = error.aftermath() else {
            panic!("{error}");
        };
        for changed in [name, "timezone_state", "manualTime"] {
            assert!(left.iter().any(|diff| diff.key.name == changed), "{error}");
        }
        // And nothing is put back.
        assert_eq!(fake.state().changes().len(), 1);
        assert!(close(fake.state().clock(), now()));
        assert_eq!(switch.unsaved().await.unwrap().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn old_times_that_are_still_shown_are_waited_for() {
    let fake = FakeSwitch::start().await;
    fake.state().stale_reads = 2;
    let done = set(&mut fake.client()).await.unwrap();
    assert!(done.clock.is_set);
}

/// Tokens have a time at which they expire. 26 years later, it is over.
#[tokio::test]
async fn a_session_that_ends_because_of_the_clock_is_replaced() {
    let fake = FakeSwitch::start().await;
    fake.state().ends_sessions_at_clock_jump = true;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    let done = set(&mut switch).await.unwrap();
    assert!(done.clock.is_set);
    assert!(done.notes[0].contains("another login"), "{:?}", done.notes);
    assert_eq!(sent(&fake), (1, 2));
    // A small step does not end it.
    fake.state().set_clock(now() - 20);
    let done = set(&mut switch).await.unwrap();
    assert!(done.sent && done.notes.is_empty(), "{:?}", done.notes);
    assert_eq!(fake.state().logins, 2);
    // Another program with a session of its own.
    let mut other = fake.reader();
    other.system().await.unwrap();
    fake.state().set_clock(YEAR_2000);
    other.system().await.unwrap();
    assert_eq!(other.logins(), 2);
}

/// Whether the time was taken is not known then. It is not sent again, as it would be late.
#[tokio::test]
async fn a_clock_whose_request_ends_the_session_is_set_once() {
    let fake = FakeSwitch::start().await;
    fake.state().unauthorized_changes = 1;
    let mut switch = fake.client();
    let done = set(&mut switch).await.unwrap();
    assert!(done.clock.is_set);
    assert!(
        done.notes[0].contains("although there was an error"),
        "{:?}",
        done.notes
    );
    assert_eq!(sent(&fake), (1, 2));
}

#[tokio::test]
async fn a_session_that_ended_before_is_not_called_set() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let error = set_while(&mut switch, |_| fake.state().expire_sessions())
        .await
        .unwrap_err();
    assert_eq!(error.aftermath(), Some(&Aftermath::Unchanged), "{error}");
    assert!(error.reason().contains("session"), "{error}");
    assert!(untouched(&fake.state()));
}

/// The switch is busy with its sessions, or its new clock confuses it. The password is right.
#[tokio::test]
async fn a_login_that_is_not_taken_after_the_clock_jumped_is_not_a_wrong_password() {
    for answer in [
        (401, None),
        (403, None),
        (400, Some(2607)),
        (401, Some(2603)),
        (401, Some(-2)),
        (500, None),
        (200, None),
    ] {
        let fake = FakeSwitch::start().await;
        fake.state().ends_sessions_at_clock_jump = true;
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        switch.system().await.unwrap();
        fake.state().login_answers = [answer].into();
        let done = set(&mut switch).await.unwrap();
        assert!(done.clock.is_set, "{answer:?}");
        assert_eq!(sent(&fake), (1, 3), "{answer:?}");
        let store = Store::open(directory.path(), "switch").unwrap();
        let memory = store.load().unwrap();
        assert_eq!((memory.rejected, memory.doubted), (None, None));
    }
}

/// Nor is one that is not taken for longer. But then it is left to later, as too many wrong ones lock all logins.
#[tokio::test]
async fn logins_that_stay_impossible_are_not_kept_up() {
    let fake = FakeSwitch::start().await;
    fake.state().ends_sessions_at_clock_jump = true;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    switch.system().await.unwrap();
    fake.state().login_answers = [(401, None); 20].into();
    let error = set(&mut switch).await.unwrap_err();
    let Error::NotChecked { what, .. } = &error else {
        panic!("{error}");
    };
    assert!(what.contains("may be set"), "{error}");
    assert!(error.chain().contains("can be tried again"), "{error}");
    assert_eq!(sent(&fake), (1, 3));
    assert!(close(fake.state().clock(), now()));
    let store = Store::open(directory.path(), "switch").unwrap();
    let memory = store.load().unwrap();
    assert_eq!(memory.rejected, None);
    assert_eq!(memory.doubted.unwrap().times, 2);
    // The next program has no trouble.
    fake.state().login_answers.clear();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut next = fake.client_in(directory.path());
    assert!(next.clock().await.unwrap().is_set);
    assert_eq!(store.load().unwrap().doubted, None);
}

/// Nor are answers that say nothing, as the switch may still count them as wrong passwords.
#[tokio::test]
async fn logins_without_an_answer_are_not_kept_up() {
    for status in [500, 503, 200] {
        let fake = FakeSwitch::start().await;
        fake.state().ends_sessions_at_clock_jump = true;
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        switch.system().await.unwrap();
        fake.state().login_answers = vec![(status, None); 1000].into();
        let error = set(&mut switch).await.unwrap_err();
        assert!(matches!(error, Error::NotChecked { .. }), "{error}");
        assert_eq!(sent(&fake), (1, 3), "{status}");
        let store = Store::open(directory.path(), "switch").unwrap();
        let memory = store.load().unwrap();
        assert_eq!((memory.rejected, memory.doubted), (None, None));
    }
}

#[tokio::test]
async fn sessions_that_never_last_are_given_up_on() {
    let fake = FakeSwitch::start().await;
    fake.state().no_sessions_after_clock_jump = true;
    let mut switch = fake.client();
    let error = set(&mut switch).await.unwrap_err();
    assert!(matches!(error, Error::NotChecked { .. }), "{error}");
    assert!(error.chain().contains("session"), "{error}");
    let logins = fake.state().logins;
    assert!((3..10).contains(&logins), "{logins}");
}

#[tokio::test]
async fn an_answer_that_gets_lost_is_not_an_error_if_the_clock_is_right() {
    let fake = FakeSwitch::start().await;
    fake.state().loses_answers = 1;
    let done = set(&mut fake.client()).await.unwrap();
    assert!(
        done.notes[0].contains("although there was an error"),
        "{:?}",
        done.notes
    );
    assert_eq!(fake.state().changes().len(), 1);
}

#[tokio::test]
async fn a_switch_that_goes_away_leaves_an_unknown_clock() {
    let fake = FakeSwitch::start().await;
    let mut timing = Timing::for_tests();
    timing.patience = Duration::from_millis(100);
    let mut switch = Switch::with_timing("switch", fake.route(), Some(FakeSwitch::login()), timing)
        .unwrap()
        .allow_changes();
    let error = set_while(&mut switch, |_| fake.state().dead = true)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::NotChecked { .. }), "{error}");
}

/// A switch that starts over while its clock is set has no clock, and an uptime that also went back.
#[tokio::test]
async fn a_restart_is_not_taken_for_a_clock_that_jumped() {
    for loses_clock in [true, false] {
        let fake = FakeSwitch::start().await;
        fake.state().loses_clock_at_restart = loses_clock;
        let mut switch = fake.client();
        let error = set_while(&mut switch, |_| fake.state().power_cycle())
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Harm { .. }), "{error}");
        assert!(error.reason().contains("restarted"), "{error}");
    }
}

async fn set_contact(switch: &mut Switch) {
    let changes = Change::parse("system", &["systemContact=x"]).unwrap();
    let plan = switch.plan(&changes, Consent::default()).await.unwrap();
    switch.apply(&plan, pending(), |_| {}).await.unwrap();
}

/// Remembers a change and a save in doubt, as if they had been made some time ago.
async fn remember(switch: &mut Switch, store: &Store, seconds: u64) {
    set_contact(switch).await;
    store
        .update(|memory| {
            memory.unsaved.as_mut().unwrap().unix_time = now() - seconds;
            memory.save_in_doubt = Some(now() - seconds);
        })
        .unwrap();
}

/// Whether what was changed and not saved is still remembered, as after no restart.
async fn is_remembered(switch: &mut Switch) -> bool {
    let status = switch.flash_status().await.unwrap();
    let contact = |list: &Vec<String>| list.iter().any(|text| text.contains("systemContact"));
    status
        .unsaved
        .is_some_and(|unsaved| contact(&unsaved.list()))
        && status.save_in_doubt_unix_time.is_some()
}

async fn events(switch: &mut Switch, before: &Sample) -> Vec<String> {
    let after = switch.sample().await.unwrap();
    Interval::between(before, &after, Wide::default()).events
}

#[tokio::test]
async fn a_clock_that_jumps_is_not_a_restart() {
    for follows in [false, true] {
        let fake = FakeSwitch::start().await;
        fake.state().uptime_follows_clock = follows;
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        let store = Store::open(directory.path(), "switch").unwrap();
        remember(&mut switch, &store, 4000).await;
        let before = switch.sample().await.unwrap();
        let done = set(&mut switch).await.unwrap();
        let told = done.notes.iter().any(|note| note.contains("uptime"));
        assert_eq!(told, follows, "{:?}", done.notes);
        assert_eq!(events(&mut switch, &before).await, [""; 0]);
        assert!(is_remembered(&mut switch).await);
    }
}

/// A switch that is up for `uptime` seconds, and whose clock is ahead by `ahead` seconds.
async fn fake_with_clock_ahead(uptime: u64, ahead: u64, follows: bool) -> FakeSwitch {
    let fake = FakeSwitch::start().await;
    let mut state = fake.state();
    state.uptime_follows_clock = follows;
    state.uptime_base = uptime;
    state.set_clock(now() + ahead);
    state.clock_moved = 0;
    // So that the settings do not change.
    state.set(PATH, "", "timezone_state", json!(1));
    drop(state);
    fake
}

/// Has everything that is remembered happen some time ago, as if that time had passed.
fn pass(fake: &FakeSwitch, store: &Store, seconds: u64) {
    fake.state().uptime_base += seconds;
    let update = |memory: &mut trendnet_teg3102ws_config::store::Memory| {
        memory.unsaved.as_mut().unwrap().unix_time -= seconds;
        *memory.save_in_doubt.as_mut().unwrap() -= seconds;
        if let Some(uptime) = &mut memory.uptime {
            uptime.started -= seconds;
        }
    };
    store.update(update).unwrap();
}

/// If the uptime goes along, the switch looks as if it had started after the change was made. It is 0 for a while if
/// the clock goes back by more than that.
#[tokio::test]
async fn a_clock_that_goes_back_is_not_a_restart() {
    for (ahead, follows) in [(1800, false), (1800, true), (9000, false), (9000, true)] {
        let fake = fake_with_clock_ahead(5000, ahead, follows).await;
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        let store = Store::open(directory.path(), "switch").unwrap();
        remember(&mut switch, &store, 4000).await;
        assert!(is_remembered(&mut switch).await);
        let before = switch.sample().await.unwrap();
        let done = set(&mut switch).await.unwrap();
        let told = done.notes.iter().any(|note| note.contains("uptime"));
        assert_eq!(told, follows, "{ahead}: {:?}", done.notes);
        assert!(is_remembered(&mut switch).await, "{ahead} {follows}");
        assert_eq!(events(&mut switch, &before).await, [""; 0]);
        // Whatever the switch shows, the uptime is known.
        for seconds in [0, 300, 3000, 4000] {
            pass(&fake, &store, seconds);
            assert!(is_remembered(&mut switch).await, "{ahead} {follows}");
        }
        let uptime = switch.system().await.unwrap().uptime_s.unwrap();
        assert!(close(uptime, 5000 + 7300), "{ahead} {follows}: {uptime}");
        // After a real restart, it is gone.
        fake.state().power_cycle();
        pass(&fake, &store, 1200);
        assert!(!is_remembered(&mut switch).await, "{ahead} {follows}");
        let uptime = switch.system().await.unwrap().uptime_s.unwrap();
        assert!(close(uptime, 1200), "{ahead} {follows}: {uptime}");
    }
}

/// An uptime that went along is the sum of what the clock did.
#[tokio::test]
async fn the_uptime_is_known_however_often_the_clock_is_set() {
    let fake = fake_with_clock_ahead(5000, 1800, true).await;
    let directory = tempfile::tempdir().unwrap();
    let mut switch = fake.client_in(directory.path());
    for time in [None, Some(1_500_000_000), Some(2_000_000_000), None] {
        let target = time.map_or_else(Target::now, Target::at).unwrap();
        let plan = switch.plan_clock(&target).await.unwrap();
        let done = switch.set_clock(&plan, |_| {}).await.unwrap();
        assert!(done.notes[0].contains("uptime"), "{:?}", done.notes);
        let uptime = switch.system().await.unwrap().uptime_s.unwrap();
        // The times are only known by the second.
        assert!(uptime.abs_diff(5000) <= 12, "{time:?}: {uptime}");
    }
}

/// Also if nobody could look at what became of it.
#[tokio::test]
async fn a_clock_that_goes_back_without_being_checked_is_not_a_restart() {
    for follows in [false, true] {
        let fake = fake_with_clock_ahead(5000, 1800, follows).await;
        fake.state().ends_sessions_at_clock_jump = true;
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        let store = Store::open(directory.path(), "switch").unwrap();
        remember(&mut switch, &store, 4000).await;
        fake.state().login_answers = vec![(500, None); 2].into();
        let error = set(&mut switch).await.unwrap_err();
        assert!(matches!(error, Error::NotChecked { .. }), "{error}");
        let mut next = fake.client_in(directory.path());
        assert!(is_remembered(&mut next).await, "{follows}");
        let uptime = next.system().await.unwrap().uptime_s.unwrap();
        assert!(close(uptime, 5000), "{follows}: {uptime}");
    }
}

/// The uptime and the clock both tell of a restart then.
#[tokio::test]
async fn a_restart_is_not_taken_for_a_clock_that_goes_back() {
    let fake = fake_with_clock_ahead(1000, 3600, true).await;
    let error = set_while(&mut fake.client(), |_| fake.state().power_cycle())
        .await
        .unwrap_err();
    assert!(error.reason().contains("restarted"), "{error}");
}

/// After a real restart, all of it is gone, whatever the clock was.
#[tokio::test]
async fn restarts_after_the_clock_was_set_are_noticed() {
    for (follows, loses_clock) in [(false, false), (false, true), (true, true)] {
        let fake = FakeSwitch::start().await;
        {
            let mut state = fake.state();
            state.uptime_follows_clock = follows;
            state.loses_clock_at_restart = loses_clock;
        }
        let directory = tempfile::tempdir().unwrap();
        let mut switch = fake.client_in(directory.path());
        set(&mut switch).await.unwrap();
        let before = switch.sample().await.unwrap();
        fake.state().power_cycle();
        let events = events(&mut switch, &before).await;
        assert!(events[0].contains("restarted"), "{events:?}");
        let store = Store::open(directory.path(), "switch").unwrap();
        store
            .update(|memory| memory.unsaved.as_mut().unwrap().unix_time -= 120)
            .unwrap();
        assert_eq!(switch.unsaved().await.unwrap(), None);
        // The clock is what it is.
        let clock = switch.clock().await.unwrap();
        assert_eq!(clock.is_set, !loses_clock);
        assert_eq!(close(clock.unix_time, now()), !loses_clock);
    }
}

/// The clock runs, so it is not a difference, and nothing sets it back.
#[tokio::test]
async fn snapshots_do_not_have_the_clock() {
    let fake = FakeSwitch::start().await;
    let mut switch = fake.client();
    let before = switch.snapshot().await.unwrap();
    set(&mut switch).await.unwrap();
    let after = switch.snapshot().await.unwrap();
    let differences = before.compare(&after);
    let shown: Vec<_> = differences
        .settings
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(shown, ["time.timezone_state: 0 -> 1"]);
    // Nor is there a way to put anything of it back.
    assert!(differences.settings[0].change().is_err());
    // Also if a file had it.
    let mut odd = before.clone();
    let time = odd.areas.get_mut("time").unwrap();
    time.insert("manualTime".to_owned(), json!("2000-01-01T00:00:00+00:00"));
    for diff in after.compare(&odd).settings {
        assert!(diff.change().is_err(), "{diff}");
    }
}

/// The times of the log are in UTC, whatever the zone.
#[tokio::test]
async fn the_log_has_times_in_utc() {
    let fake = FakeSwitch::start().await;
    fake.state().set(PATH, "", "sntpTimeZone", json!("+08:00"));
    let mut switch = fake.reader();
    let log = switch.log(LogKind::Ram).await.unwrap();
    assert_eq!(log[1].unix_time, Some(1_764_000_000));
    assert!(log[1].has_time() && !log[0].has_time());
}
