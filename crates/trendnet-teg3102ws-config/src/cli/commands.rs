//! What the commands do that only read. [`super::change`] has the others.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;
use trendnet_teg3102ws_config::actions::PingSummary;
use trendnet_teg3102ws_config::health::{Facts, Severity, judge};
use trendnet_teg3102ws_config::monitor::{Interval, Sample};
use trendnet_teg3102ws_config::settings::Differences;
use trendnet_teg3102ws_config::status::{LogKind, Wide};
use trendnet_teg3102ws_config::{Area, Config, Error, Mac, Snapshot, Store, Switch, parse_ports};

use super::{
    ClockCommand, Command, HEALTH_PROBLEM, MonitorArgs, Session, SettingsCommand, change, firmware,
    print,
};

/// A monitor keeps going when a switch is away, and tries again at least this often.
const MONITOR_RETRY: Duration = Duration::from_secs(10);

pub async fn run(session: &mut Session, command: Command) -> Result<ExitCode> {
    let json = session.json;
    match command {
        Command::Status => {
            let all = facts(session).await?;
            print::status(&all, json)?;
            // The others are shown in any case.
            let read = all.iter().all(|facts| facts.system.is_some());
            return Ok(if read {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        Command::Health { all } => return health(session, all).await,
        Command::Monitor(args) => {
            monitor(&mut session.switches, &args, json).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Command::Capture { directory } => return capture_all(session, &directory).await,
        _ => {}
    }
    let Some(switch) = session.switches.first() else {
        bail!("no switch was chosen");
    };
    // With an error, it has to be clear which switch it is about.
    let name = format!("{} at {}", switch.key(), switch.route());
    one_switch(session, command).await.context(name)
}

async fn one_switch(session: &mut Session, command: Command) -> Result<ExitCode> {
    let json = session.json;
    let Some(switch) = session.switches.first_mut() else {
        bail!("no switch was chosen");
    };
    match command {
        Command::System => {
            let system = switch.system().await?;
            let load = switch.load().await.ok();
            let board = switch.board().await.ok();
            print::system(&system, load.as_ref(), board.as_ref(), json)?;
        }
        Command::Ports => print::ports(&switch.ports().await?, json)?,
        Command::Counters { every: None } => print::counters(&switch.counters().await?, json)?,
        Command::Counters {
            every: Some(seconds),
        } => {
            let before = switch.sample().await?;
            tokio::time::sleep(Duration::from_secs(seconds.max(1))).await;
            let after = switch.sample().await?;
            print::traffic(&Interval::between(&before, &after, Wide::default()), json)?;
        }
        Command::MacTable { port } => {
            let mut entries = switch.mac_table().await?;
            if let Some(ports) = port {
                let ports = parse_ports(&ports)?;
                entries.retain(|entry| entry.port.is_some_and(|port| ports.contains(&port)));
            }
            print::mac_table(&entries, json)?;
        }
        Command::Stp => {
            let tree = switch.spanning_tree().await?;
            let ports = match switch.stp_ports().await {
                // Spanning tree is off.
                Err(Error::Unavailable { .. }) => Vec::new(),
                other => other?,
            };
            print::spanning_tree(&tree, &ports, json)?;
        }
        Command::Loops => {
            let enabled = switch.settings(Area::Loops).await?.is_on(None, "enable");
            print::loops(enabled, &switch.loops().await?, json)?;
        }
        Command::Sfp => print::modules(&switch.sfps().await?, json)?,
        Command::Igmp => print::igmp(&switch.igmp().await?, json)?,
        Command::Lldp => print::neighbors(&switch.lldp_neighbors().await?, json)?,
        Command::Logs { flash, last } => {
            let kind = if flash { LogKind::Flash } else { LogKind::Ram };
            print::logs(&switch.log(kind).await?, last, json)?;
        }
        Command::Clock {
            command: None | Some(ClockCommand::Show),
        } => print::switch_clock(&switch.clock().await?, json)?,
        // As the switch gives it, so it is JSON in any case.
        Command::Show { area } => print::json(&switch.read(area).await?)?,
        Command::Settings(SettingsCommand::Get { target }) => {
            let (area, ports) = match target.split_once('.') {
                Some((area, ports)) => (area, Some(parse_ports(ports)?)),
                None => (target.as_str(), None),
            };
            let area: Area = area.parse()?;
            let ports: Option<Vec<_>> = ports.map(|ports| ports.into_iter().collect());
            if ports.is_some() && !area.has_ports() {
                bail!(Error::Ports {
                    area,
                    needed: false
                });
            }
            let settings = switch.settings(area).await?;
            let known = settings.ports();
            if let Some(&port) = ports.iter().flatten().find(|port| !known.contains(port)) {
                bail!(Error::NoSuchPort { area, port, known });
            }
            print::settings(&settings, ports.as_deref(), json)?;
        }
        Command::Settings(SettingsCommand::Save { file }) => {
            let snapshot = switch.snapshot().await?;
            let mut out = create(&file)?;
            writeln!(out, "{}", serde_json::to_string_pretty(&snapshot)?)?;
            for (area, why) in &snapshot.missing {
                print::note!("Without {area}: {why}.");
            }
            for (area, why) in &snapshot.failed {
                print::note!("COULD NOT READ {area}: {why}.");
            }
            let saved = snapshot.areas.len();
            let text = format!("Stored the settings of {saved} areas of {}.", switch.key());
            let value = json!({
                "saved": saved, "missing": snapshot.missing, "failed": snapshot.failed,
            });
            print::result(json, &value, &text)?;
            if !snapshot.failed.is_empty() {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Settings(SettingsCommand::Diff { before, .. }) => {
            let diffs = load_snapshot(&before)?.compare(&switch.snapshot().await?);
            print::differences(&diffs, json)?;
            return Ok(compared(&diffs));
        }
        Command::Ping { host } => {
            let output = switch.ping(&host).await?;
            let summary = PingSummary::parse(&output);
            print::ping(&output, summary, json)?;
            if summary.is_some_and(|summary| summary.received == 0) {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Trace { host } => {
            let output = switch.trace(&host).await?;
            print::ping(&output, None, json)?;
        }
        Command::Password(super::PasswordCommand::Check) => {
            switch.check_login().await?;
            let default = switch.has_default_password() == Some(true);
            let text = if default {
                "The switch accepts the password. It is the default, and should be changed."
            } else {
                "The switch accepts the password."
            };
            print::result(json, &json!({ "accepted": true, "default": default }), text)?;
        }
        Command::Firmware(command) => return firmware::run(session, command).await,
        command => return change::run(session, command).await,
    }
    Ok(ExitCode::SUCCESS)
}

/// Whether everything could be compared. That there are differences is not a failure.
pub fn compared(diffs: &Differences) -> ExitCode {
    if diffs.only_first.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The Ethernet addresses of the project's switches, as far as they are known.
pub fn known_switches(config: &Config) -> Vec<Mac> {
    let directory = Store::default_directory();
    config
        .switches()
        .iter()
        .filter_map(|key| {
            let configured = config.switch(key).ok().and_then(|entry| entry.mac);
            let remembered = || {
                let store = Store::open(directory.as_deref()?, key).ok()?;
                store.load().ok()?.mac
            };
            configured.or_else(remembered)
        })
        .collect()
}

/// Reads all switches. One that cannot be read does not hide the others.
async fn facts(session: &mut Session) -> Result<Vec<Facts>> {
    // First, so that the switches know each other.
    let mut strange = Vec::new();
    for switch in &mut session.switches {
        strange.push(switch.recognize().await.err());
    }
    let known = known_switches(&session.config);
    let mut all = Vec::new();
    for (switch, strange) in session.switches.iter_mut().zip(strange) {
        all.push(match strange {
            // It can be read, but there is something odd about it.
            None
            | Some(
                Error::WrongSwitch { .. }
                | Error::WrongModel {
                    before_login: false,
                    ..
                }
                | Error::MacUnknown
                | Error::Damaged { .. }
                | Error::Store { .. },
            ) => match switch.facts(&known).await {
                Ok(mut facts) => {
                    facts.unread.extend(strange.map(|error| error.chain()));
                    facts
                }
                Err(error) => Facts::none(switch.key(), &error),
            },
            // Waiting for each part of a switch that does not answer would take minutes.
            Some(error) => Facts::none(switch.key(), &error),
        });
    }
    Ok(all)
}

async fn health(session: &mut Session, with_good: bool) -> Result<ExitCode> {
    let all: Vec<_> = facts(session)
        .await?
        .iter()
        .map(|facts| (facts.key.clone(), judge(facts)))
        .collect();
    print::findings(&all, with_good, session.json)?;
    let mut findings = all.iter().flat_map(|(_, findings)| findings);
    if findings.any(|finding| finding.severity == Severity::Problem) {
        Ok(ExitCode::from(HEALTH_PROBLEM))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

async fn monitor(switches: &mut [Switch], args: &MonitorArgs, json: bool) -> Result<()> {
    let mut log = match &args.log {
        Some(path) => Some(
            private(OpenOptions::new().create(true).append(true))
                .open(path)
                .with_context(|| format!("cannot write to {}", path.display()))?,
        ),
        None => None,
    };
    let every = Duration::from_secs(args.every.max(1));
    let mut stop = std::pin::pin!(stop_signal()?);
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut previous: BTreeMap<String, Sample> = BTreeMap::new();
    let mut wide: BTreeMap<String, Wide> = BTreeMap::new();
    let mut taken = 0;
    let mut given_up: BTreeMap<String, String> = BTreeMap::new();
    while args.count.is_none_or(|count| taken < count) {
        tokio::select! {
            _ = ticks.tick() => {}
            () = &mut stop => return Ok(()),
        }
        taken += 1;
        let mut failed = false;
        for switch in &mut *switches {
            let key = switch.key().to_owned();
            if given_up.contains_key(&key) {
                continue;
            }
            let sample = tokio::select! {
                sample = switch.sample() => sample,
                () = &mut stop => return Ok(()),
            };
            let sample = match sample {
                Ok(sample) => sample,
                Err(error) => {
                    failed = true;
                    let message = error.chain();
                    // Trying again would make it worse. The other switch is another matter.
                    if error.is_about_login() && !matches!(error, Error::LockedOut) {
                        given_up.insert(key.clone(), message.clone());
                    }
                    print::monitor_failure(&key, &message, json);
                    if let Some(log) = &mut log {
                        writeln!(log, "{}", print::failure_json(&key, &message))?;
                    }
                    continue;
                }
            };
            if let Some(log) = &mut log {
                writeln!(log, "{}", serde_json::to_string(&sample)?)?;
            }
            let wide = wide.entry(key.clone()).or_default();
            *wide = wide.or(sample.wide_counters());
            let interval = previous
                .get(&key)
                .map(|previous| Interval::between(previous, &sample, *wide));
            print::sample(&sample, interval.as_ref(), args.quiet, json);
            previous.insert(key, sample);
        }
        if given_up.len() == switches.len() {
            let reasons: Vec<_> = given_up
                .iter()
                .map(|(key, why)| format!("{key}: {why}"))
                .collect();
            return Err(anyhow!(
                "no switch is left to watch. {}",
                reasons.join("; ")
            ));
        }
        if failed && every > MONITOR_RETRY {
            ticks.reset_after(MONITOR_RETRY);
        }
    }
    Ok(())
}

pub fn load_snapshot(path: &Path) -> Result<Snapshot> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let snapshot: Snapshot = serde_json::from_str(&text)
        .with_context(|| format!("{} does not have stored settings", path.display()))?;
    if snapshot.areas.is_empty() {
        bail!("{} does not have stored settings", path.display());
    }
    Ok(snapshot)
}

/// Creates files that only their owner can read.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

/// Creates a file that does not exist yet, and that only its owner can read.
pub fn create(path: &Path) -> Result<fs::File> {
    private(OpenOptions::new().write(true).create_new(true))
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))
}

/// Ends when the program is told to stop. Signals count from the time of the call.
pub fn stop_signal() -> Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        Ok(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
                _ = hangup.recv() => {}
            }
        })
    }
    #[cfg(not(unix))]
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

/// Stores the answers of all switches. One that cannot be read does not keep the others from being stored.
async fn capture_all(session: &mut Session, directory: &Path) -> Result<ExitCode> {
    let mut results = Vec::new();
    let mut code = ExitCode::SUCCESS;
    for switch in &mut session.switches {
        let directory = directory.join(switch.key());
        match capture(switch, &directory).await {
            Ok(saved) => {
                if !session.json {
                    print::out!(
                        "{}: stored {saved} answers in {}. They are private.",
                        switch.key(),
                        directory.display()
                    );
                }
                results.push(json!({ "switch": switch.key(), "saved": saved }));
            }
            Err(error) => {
                code = ExitCode::FAILURE;
                print::note!("{}: {error:#}.", switch.key());
                results.push(json!({ "switch": switch.key(), "failure": format!("{error:#}") }));
            }
        }
    }
    if session.json {
        print::json(&results)?;
    }
    Ok(code)
}

/// Stores the answers of all areas. Returns how many.
async fn capture(switch: &mut Switch, directory: &Path) -> Result<usize> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    let mut saved = 0;
    for &area in Area::ALL {
        let (status, answer) = switch.capture(area).await?;
        let path = directory.join(format!("{area}.json"));
        // A file that exists would keep its permissions.
        match fs::remove_file(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            result => result?,
        }
        let text = serde_json::to_string_pretty(&json!({ "status": status, "answer": answer }))?;
        create(&path)?
            .write_all(text.as_bytes())
            .with_context(|| format!("cannot write {}", path.display()))?;
        saved += 1;
    }
    Ok(saved)
}
