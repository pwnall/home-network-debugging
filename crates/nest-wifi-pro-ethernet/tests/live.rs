//! The library against the real network. Ignored unless asked for.
//!
//! `just nest-test-read` runs these. They change nothing, and show no addresses. The README has the strategy.

#![cfg(target_os = "linux")]

use std::path::Path;
use std::time::Duration;

use nest_wifi_pro_ethernet::capture::{Options, Reception};
use nest_wifi_pro_ethernet::survey::{End, EndReason, Medium};
use nest_wifi_pro_ethernet::unit::Role;
use nest_wifi_pro_ethernet::{Capture, Interface, Survey, Unit};
use serde_json::Value;

/// Long enough for messages that come every 60 seconds.
const CAPTURE: Duration = Duration::from_secs(65);

fn config() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/network.json");
    let text = std::fs::read_to_string(path).expect("data/network.json");
    serde_json::from_str(&text).expect("valid JSON")
}

#[tokio::test]
#[ignore = "needs the real network"]
async fn read_router_status() {
    let config = config();
    let host = config["router"]["ip"].as_str().expect("router.ip");
    let status = Unit::new(host)
        .expect("a client")
        .status()
        .await
        .expect("a status");
    assert_eq!(status.role, Some(Role::Root));
    assert!(status.uptime_seconds.is_some());
    assert!(status.wan_kind().is_some());
    // Not known well enough to be required.
    println!("software version: {}", status.software.is_some());
    println!("mesh interface: {}", status.mesh.interface.is_some());
    println!("mesh channel: {}", status.mesh.channel.is_some());
}

/// Captures from the first switch, and checks that its BPDUs arrive.
async fn capture(reception: Reception) -> u64 {
    let config = config();
    let name = config["primary"]["eth-main"]["interface"]
        .as_str()
        .expect("primary.eth-main.interface");
    let interface = Interface::find(name).expect("an interface");
    let options = Options {
        reception,
        everything: false,
    };
    let mut capture = Capture::open(&interface, options).expect("a capture");
    let mut survey = Survey::new(Medium::Wired);
    let until = async {
        tokio::time::sleep(CAPTURE).await;
        EndReason::Done
    };
    let reason = capture
        .run(until, |frame| {
            survey.add(frame);
            Ok(())
        })
        .await;
    assert_eq!(reason, EndReason::Done);
    let statistics = capture.statistics().expect("statistics");
    let report = survey.finish(End {
        reason,
        seconds: Some(CAPTURE.as_secs_f64()),
        dropped: Some(statistics.dropped),
        link_changes: None,
    });
    println!("{} frames", report.frames);
    assert_eq!(statistics.dropped, 0);
    // Frames can arrive between the last one and the count.
    assert!(statistics.received >= report.frames);
    assert_eq!(report.cut_short, 0);
    assert_eq!(report.bridges.len(), 1, "one switch");
    let bridge = &report.bridges[0];
    let expected = CAPTURE.as_secs_f64() / bridge.hello_seconds;
    let seen = bridge.bpdus.count as f64;
    assert!(
        (seen - expected).abs() <= 3.0,
        "{seen} BPDUs, expected {expected}"
    );
    println!("wrong frames: {:?}", report.malformed);
    bridge.bpdus.count
}

#[tokio::test]
#[ignore = "needs the real network and CAP_NET_RAW"]
async fn read_capture_of_multicast() {
    capture(Reception::AllMulticast).await;
}

#[tokio::test]
#[ignore = "needs the real network and CAP_NET_RAW"]
async fn read_capture_in_promiscuous_mode() {
    capture(Reception::Promiscuous).await;
}
