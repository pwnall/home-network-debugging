//! Drives the real, unblessed runner binary: outside targets are refused, and an inside target
//! gets past confinement and stops at the blessing check instead.

use std::process::Command;

const RUNNER: &str = env!("CARGO_BIN_EXE_netdebug-dev-runner");

fn refusal(target: &str) -> String {
    let output = Command::new(RUNNER)
        .arg(target)
        .output()
        .expect("runner runs");
    assert!(!output.status.success(), "the runner exec'd {target}");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn outside_targets_are_refused() {
    assert!(refusal("/bin/sh").contains("not a descendant"));
    assert!(refusal("/bin/../bin/sh").contains("`..` component"));
    assert!(refusal("/nonexistent-4f2a/binary").contains("cannot resolve exec target"));
}

#[test]
fn an_inside_target_reaches_the_blessing_check() {
    // The copy cargo builds under target/ never carries capabilities.
    let message = refusal(RUNNER);
    assert!(message.contains("not blessed"), "{message}");
    assert!(message.contains("just bless-dev-runner"), "{message}");
}
