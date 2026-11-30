//! The parsers against what real units sent and answered.
//!
//! Captures and statuses are private, so they are not in the repository. `nest-check capture --write` and
//! `nest-check save-status` write them to `data/`. Without them, these tests do nothing. They show the names
//! of files, and no content.

use std::path::PathBuf;

use nest_wifi_pro_ethernet::survey::{Cadence, End, EndReason, Medium};
use nest_wifi_pro_ethernet::{CaptureFile, Error, Report, Survey, UnitStatus};

/// Cadences of fewer sightings say little.
const ENOUGH: u64 = 5;

/// The private files in a directory of `data/`.
fn files(directory: &str, extensions: &[&str]) -> Vec<PathBuf> {
    let data = std::env::var_os("NEST_DATA").map_or_else(
        || PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../data")),
        PathBuf::from,
    );
    let mut files: Vec<_> = std::fs::read_dir(data.join(directory))
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| {
            path.extension()
                .is_some_and(|found| extensions.iter().any(|extension| found == *extension))
        })
        .collect();
    files.sort();
    if files.is_empty() {
        eprintln!("There are no files, so there is nothing to test.");
    }
    files
}

fn reports() -> Vec<(String, Report)> {
    let mut reports = Vec::new();
    for path in files("", &["pcap", "pcapng"]) {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let mut file = match CaptureFile::open(&path) {
            Ok(file) => file,
            Err(Error::LinkType { number, .. }) => {
                eprintln!("{name} is not an Ethernet capture, but of link type {number}");
                continue;
            }
            Err(error) => panic!("{}", error.chain()),
        };
        let mut survey = Survey::new(Medium::File);
        loop {
            match file.next_frame() {
                Ok(Some(frame)) => {
                    survey.add(&frame);
                }
                Ok(None) => break,
                // A capture that was killed.
                Err(Error::Truncated { .. }) => {
                    eprintln!("{name} ends in the middle of a frame");
                    break;
                }
                Err(error) => panic!("{}", error.chain()),
            }
        }
        reports.push((name, survey.finish(End::of_file(EndReason::Done, None))));
    }
    reports
}

fn is_about(cadence: &Cadence, seconds: f64) -> bool {
    cadence
        .typical_seconds
        .is_some_and(|typical| (typical - seconds).abs() < seconds / 5.0)
}

#[test]
fn frames_are_understood() {
    for (name, report) in reports() {
        assert!(report.frames > 0, "{name}");
        for (what, count) in &report.malformed {
            eprintln!("{name}: {count} wrong frames: {what}");
            for protocol in ["STP", "DHCP", "router advertisement", "ARP"] {
                assert!(!what.starts_with(protocol), "{name}: {what}");
            }
        }
        for bridge in &report.bridges {
            assert!(bridge.bridge.is_some(), "{name}");
            if bridge.bpdus.count >= ENOUGH {
                assert!(is_about(&bridge.bpdus, bridge.hello_seconds), "{name}");
            }
        }
        eprintln!(
            "{name}: {} units, {} bridges, {} routers",
            report.units.len(),
            report.bridges.len(),
            report.routers.len()
        );
    }
}

#[test]
fn units_probe_every_30_seconds() {
    for (name, report) in reports() {
        for sender in &report.senders {
            let Some(probes) = sender.signals.get("DHCP probe") else {
                continue;
            };
            if probes.count >= ENOUGH {
                assert!(is_about(probes, 30.0), "{name}");
            }
            // Not known well enough to be required.
            if let Some(offset) = sender.probe_clock_offset_seconds {
                let is_clock = offset.abs() < 24.0 * 3600.0;
                eprintln!("{name}: transaction IDs of probes are the time: {is_clock}");
            }
        }
    }
}

#[test]
fn statuses_are_understood() {
    for path in files("nest-status", &["json"]) {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let body = std::fs::read(&path).unwrap();
        let status = UnitStatus::parse(&body).unwrap();
        assert!(status.role.is_some(), "{name} has no role");
        assert!(status.uptime_seconds.is_some(), "{name} has no uptime");
        // Not known well enough to be required.
        for (part, there) in [
            ("software version", status.software.is_some()),
            ("WAN address", status.wan_kind().is_some()),
            ("mesh interface", status.mesh.interface.is_some()),
            ("mesh channel", status.mesh.channel.is_some()),
        ] {
            if !there {
                eprintln!("{name} has no {part}");
            }
        }
    }
}
