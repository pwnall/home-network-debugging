//! What the commands do.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use clap::CommandFactory;
use nest_wifi_pro_ethernet::findings::{judge_report, judge_units};
use nest_wifi_pro_ethernet::monitor::{Clock, Reading, Watch};
use nest_wifi_pro_ethernet::survey::{End, EndReason, Medium};
use nest_wifi_pro_ethernet::{CaptureFile, Error, Report, Survey, Unit, UnitStatus};
use serde_json::{Value, json};

use super::config::{Config, ip_address};
use super::output::{self, note, out};
use super::print::{self, printable};
use super::{Cli, MonitorArgs, NetworkArg, ShowArgs, UnitArgs, signal};

#[cfg(target_os = "linux")]
pub use live::capture;

/// How often units are asked at most. How they answer to many requests is not known.
const SHORTEST_EVERY_SECONDS: u64 = 10;

/// How many files of a unit can be saved in one second.
const MOST_FILES: u32 = 100;

/// Capturing, which only works on Linux.
#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::cli::CaptureArgs;
    use crate::cli::signal::Stop;
    use nest_wifi_pro_ethernet::capture::{Options, Reception};
    use nest_wifi_pro_ethernet::{Capture, CaptureWriter, Interface};
    use tokio::time::{Instant, sleep};

    pub async fn capture(args: &CaptureArgs, config: &Path, json: bool) -> Result<ExitCode> {
        let (interface, config) = match &args.interface {
            Some(name) => (Interface::find(name)?, Config::read_if_possible(config)),
            None => {
                let config = Config::read(config)?;
                (config.find_interface()?, config)
            }
        };
        let network = config.network(args.show.network, Some(interface.name()));
        let mut stop = std::pin::pin!(signal::stop()?);
        let options = Options {
            reception: if args.promiscuous {
                Reception::Promiscuous
            } else {
                Reception::AllMulticast
            },
            everything: args.everything,
        };
        let links_before = interface.link_changes();
        let mut capture = Capture::open(&interface, options)?;
        // Not before the capture is known to work, so that no empty file is left behind.
        let mut writer = match &args.write {
            Some(path) => Some(CaptureWriter::create(path)?),
            None => None,
        };
        note!(
            "Capturing on {} for {} seconds. Ctrl-C ends it early.",
            printable(interface.name()),
            args.seconds
        );
        let mut survey = Survey::new(if interface.is_wifi() {
            Medium::Wifi
        } else {
            Medium::Wired
        });
        let mut not_shown = 0_u64;
        let start = Instant::now();
        let until = async {
            tokio::select! {
                who = &mut stop => {
                    if who == Stop::System {
                        output::hurry();
                    }
                    EndReason::Stopped
                }
                () = sleep(Duration::from_secs(args.seconds)) => EndReason::Done,
            }
        };
        let mut reason = capture
            .run(until, |frame| {
                if let Some(writer) = &mut writer {
                    writer.write(frame)?;
                }
                for event in survey.add(frame) {
                    if args.show.events && !json && !output::line_if_room(event.to_string()) {
                        not_shown += 1;
                    }
                }
                Ok(())
            })
            .await;
        let seconds = start.elapsed().as_secs_f64();
        let dropped = capture
            .statistics()
            .inspect_err(|error| note!("{}", error.chain()))
            .ok()
            .map(|statistics| statistics.dropped);
        drop(capture);
        let links_after = interface.link_changes();
        // What was seen of the interface is not all of it if it went away.
        for result in [
            interface.check(),
            writer.map_or(Ok(()), CaptureWriter::finish),
        ] {
            if let Err(error) = result
                && !matches!(reason, EndReason::Failed(_))
            {
                reason = EndReason::Failed(error.chain());
            }
        }
        let end = End {
            reason,
            seconds: Some(seconds),
            dropped,
            link_changes: links_before
                .zip(links_after)
                .map(|(before, after)| after.saturating_sub(before)),
        };
        if not_shown > 0 {
            note!("Events that are not shown, as nobody read them: {not_shown}");
        }
        show(&survey.finish(end), &args.show, &config, network, json)
    }
}

pub fn read(file: &Path, args: &ShowArgs, config: &Path, json: bool) -> Result<ExitCode> {
    let mut input = CaptureFile::open(file)?;
    let config = Config::read_if_possible(config);
    let mut survey = Survey::new(Medium::File);
    let reason = loop {
        match input.next_frame() {
            Ok(Some(frame)) => {
                for event in survey.add(&frame) {
                    if args.events && !json {
                        output::line_when_room(event.to_string());
                    }
                }
            }
            Ok(None) => break EndReason::Done,
            Err(error) => break EndReason::Failed(error.chain()),
        }
    };
    let end = End::of_file(reason, input.dropped());
    let network = config.network(args.network, None);
    show(&survey.finish(end), args, &config, network, json)
}

/// Shows a report. The exit code says whether the capture is complete, whatever was found in it.
fn show(
    report: &Report,
    args: &ShowArgs,
    config: &Config,
    network: NetworkArg,
    json: bool,
) -> Result<ExitCode> {
    let findings = judge_report(report, config.expected(network));
    print::report(report, network, &findings, args, json)?;
    Ok(match &report.end.reason {
        EndReason::Failed(error) => {
            note!("Error: {}", printable(error));
            ExitCode::FAILURE
        }
        _ => ExitCode::SUCCESS,
    })
}

/// Clients for the units that are named, or those in the configuration.
fn clients(args: &UnitArgs, config: &Path) -> Result<Vec<Unit>> {
    let mut units: Vec<Unit> = Vec::new();
    let mut add = |unit: Unit| {
        if units.iter().all(|other| other.host() != unit.host()) {
            units.push(unit);
        }
    };
    if args.addresses.is_empty() {
        let config = Config::read(config)?;
        for (key, address) in config.units()? {
            match Unit::new(&address) {
                // Does not quote what may be something else.
                Err(Error::InvalidHost { .. }) => bail!(
                    "{key} in {} has something else than the address of a host",
                    config.path().display()
                ),
                unit => add(unit?),
            }
        }
    }
    for address in &args.addresses {
        add(Unit::new(address)?);
    }
    Ok(units)
}

/// Asks all units at once.
async fn ask(units: &[Unit], clock: Clock) -> Vec<Reading> {
    let tasks: Vec<_> = units
        .iter()
        .map(|unit| {
            let unit = unit.clone();
            tokio::spawn(async move { (unit.status().await, clock.now()) })
        })
        .collect();
    let mut readings = Vec::new();
    for (unit, task) in units.iter().zip(tasks) {
        let (result, time) = match task.await {
            Ok((result, time)) => (result.map_err(|error| error.chain()), time),
            Err(error) => (Err(error.to_string()), clock.now()),
        };
        let (status, error) = match result {
            Ok(status) => (Some(status), None),
            Err(error) => (None, Some(error)),
        };
        readings.push(Reading {
            host: unit.host().to_owned(),
            time,
            status,
            error,
        });
    }
    readings
}

pub async fn units(args: &UnitArgs, all: bool, config: &Path, json: bool) -> Result<ExitCode> {
    let units = clients(args, config)?;
    let readings = ask(&units, Clock::start()).await;
    let statuses: Vec<_> = readings
        .iter()
        .filter_map(|reading| Some((reading.host.clone(), reading.status.clone()?)))
        .collect();
    print::units(&readings, &judge_units(&statuses), all, json)?;
    Ok(if statuses.len() == readings.len() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub async fn monitor(args: &MonitorArgs, config: &Path, json: bool) -> Result<ExitCode> {
    let units = clients(&args.units, config)?;
    let is_here = |unit: &Unit| ip_address(unit.host()).is_some_and(|it| it.is_loopback());
    if args.every < SHORTEST_EVERY_SECONDS && !units.iter().all(is_here) {
        let text = format!("--every has to be at least {SHORTEST_EVERY_SECONDS}");
        Cli::command()
            .error(clap::error::ErrorKind::ValueValidation, text)
            .exit();
    }
    let mut log = match &args.log {
        Some(path) => {
            Some(open_log(path).with_context(|| format!("cannot write to {}", path.display()))?)
        }
        None => None,
    };
    let mut stop = std::pin::pin!(signal::stop()?);
    // The log is reason enough to go on.
    let mut unread = std::pin::pin!(output::closed());
    let mut ticks = tokio::time::interval(Duration::from_secs(args.every));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let clock = Clock::start();
    let mut watch = Watch::new();
    let mut not_shown = 0_u64;
    let mut last_errors = Vec::new();
    for _ in 0..args.count.unwrap_or(u64::MAX) {
        let readings = tokio::select! {
            biased;
            _ = &mut stop => {
                output::hurry();
                break;
            }
            () = &mut unread, if log.is_none() => {
                note!("Nobody reads the output any more, so this ends.");
                break;
            }
            readings = async {
                ticks.tick().await;
                ask(&units, clock).await
            } => readings,
        };
        let events: Vec<_> = readings
            .iter()
            .flat_map(|reading| watch.observe(reading))
            .collect();
        let line = json!({ "unix_time": unix_time(), "units": readings, "events": events });
        if let Some(log) = &mut log {
            write_line(log, &line).context("cannot write to the log")?;
        }
        if !args.quiet || !events.is_empty() {
            let text = if json {
                print::json_line(&line)
            } else {
                print::readings(&readings, &events)
            };
            if !output::line_if_room(text) {
                not_shown += 1;
            }
        }
        last_errors = readings
            .into_iter()
            .filter_map(|reading| reading.error)
            .collect();
    }
    if not_shown > 0 {
        note!("Readings that are not shown, as nobody read them: {not_shown}");
    }
    ensure!(
        watch.has_answers() || last_errors.is_empty(),
        "no unit ever answered: {}",
        last_errors.join("; ")
    );
    Ok(ExitCode::SUCCESS)
}

/// Opens a log to append to.
fn open_log(path: &Path) -> io::Result<File> {
    let mut log = private(OpenOptions::new().read(true).append(true).create(true)).open(path)?;
    // Writing to a pipe can take forever.
    if !log.metadata()?.is_file() {
        return Err(io::Error::other("it is not a file"));
    }
    // The last line is not whole if the disk was full, or the computer was switched off.
    if log.seek(SeekFrom::End(0))? > 0 {
        log.seek(SeekFrom::End(-1))?;
        let mut last = [0];
        log.read_exact(&mut last)?;
        if last != *b"\n" {
            log.write_all(b"\n")?;
        }
    }
    Ok(log)
}

/// Writes a whole line at once, so that several programs can write to the same file.
fn write_line(log: &mut impl Write, line: &Value) -> io::Result<()> {
    let mut line = print::json_line(line);
    line.push('\n');
    log.write_all(line.as_bytes())
}

pub async fn save_status(
    directory: &Path,
    args: &UnitArgs,
    config: &Path,
    json: bool,
) -> Result<ExitCode> {
    let units = clients(args, config)?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    let seconds = unix_time() as u64;
    let mut saved = Vec::new();
    let mut failed = Vec::new();
    for unit in &units {
        let host = unit.host();
        let name = format!("{}-{seconds}", host.replace([':', '[', ']'], "_"));
        let result = match unit.raw_status().await {
            Ok(body) => save(directory, &name, &body).map(|file| (file, body)),
            Err(error) => Err(error.into()),
        };
        match result {
            Ok((file, body)) => {
                let not_understood = UnitStatus::parse(&body).err().map(|it| it.to_string());
                saved.push(json!({ "host": host, "file": file, "not_understood": not_understood }));
                if !json {
                    let file = printable(&file.display().to_string());
                    out!("Saved {file}. It is private.");
                    if let Some(what) = not_understood {
                        note!("Note: this is not understood: {what}");
                    }
                }
            }
            Err(error) => {
                let error = format!("{error:#}");
                note!("Error: {}", printable(&error));
                failed.push(json!({ "host": host, "error": error }));
            }
        }
    }
    let code = if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    };
    if json {
        print::json(&json!({ "saved": saved, "failed": failed }))?;
    }
    Ok(code)
}

/// Saves a new file. Returns its path. Leaves nothing behind if that fails.
fn save(directory: &Path, name: &str, body: &[u8]) -> Result<PathBuf> {
    for number in 1..=MOST_FILES {
        let path = match number {
            1 => directory.join(format!("{name}.json")),
            _ => directory.join(format!("{name}-{number}.json")),
        };
        let file = private(OpenOptions::new().write(true).create_new(true)).open(&path);
        let mut file = match file {
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            file => file.with_context(|| format!("cannot create {}", path.display()))?,
        };
        if let Err(error) = file.write_all(body) {
            // Only as good as it gets.
            let _ = fs::remove_file(&path);
            return Err(error).with_context(|| format!("cannot write {}", path.display()));
        }
        return Ok(path);
    }
    bail!("there are too many files like {name}.json")
}

/// Creates files that only their owner can read.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

/// Seconds since 1970.
fn unix_time() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_a_log_are_written_at_once_and_escaped() {
        struct Calls(Vec<Vec<u8>>);
        impl Write for Calls {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.push(bytes.to_vec());
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut calls = Calls(Vec::new());
        let line = json!({ "a": [1, 2, "x\u{9b}2J\u{202e}"], "b": { "c": null } });
        write_line(&mut calls, &line).unwrap();
        let [written] = &calls.0[..] else {
            panic!("{} calls", calls.0.len());
        };
        let text = std::str::from_utf8(written).unwrap();
        assert!(text.ends_with("}\n") && text.is_ascii(), "{text}");
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), line);
    }

    #[test]
    fn logs_go_on_with_a_new_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        let append = || write_line(&mut open_log(&path).unwrap(), &json!(1)).unwrap();
        append();
        append();
        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n1\n");
        fs::write(&path, "{\"half").unwrap();
        append();
        append();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"half\n1\n1\n");
        #[cfg(unix)]
        {
            let error = open_log(Path::new("/dev/null")).unwrap_err();
            assert!(error.to_string().contains("not a file"), "{error}");
        }
        assert!(open_log(dir.path()).is_err());
    }

    #[test]
    fn saved_files_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        for (body, name) in [("a", "x.json"), ("b", "x-2.json"), ("c", "x-3.json")] {
            let path = save(dir.path(), "x", body.as_bytes()).unwrap();
            assert_eq!(path, dir.path().join(name));
        }
        for (body, name) in [("a", "x.json"), ("b", "x-2.json"), ("c", "x-3.json")] {
            assert_eq!(fs::read_to_string(dir.path().join(name)).unwrap(), body);
        }
        let error = save(&dir.path().join("missing"), "x", b"").unwrap_err();
        assert!(error.to_string().contains("cannot create"), "{error}");
    }
}
