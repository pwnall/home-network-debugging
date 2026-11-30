use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use meet_workload::collect::{self, now_s};
use meet_workload::net::{Client, DEFAULT_PORT, MAX_SECONDS, Progress, Server, resolve};
use meet_workload::profile::{self, Load};
use meet_workload::say;
use meet_workload::stats::{Bucket, Summary, quantile, runs, summarize};
use meet_workload::wifi::{self, Link};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

/// A synthetic Google Meet call, to test a network without a real one.
///
/// Run `serve` on a machine that stays put, and `call` on the laptop under test. Both send each
/// other Meet-like audio and video, and the laptop reports what each direction lost.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Wait for calls
    Serve {
        /// Address to listen on
        #[arg(long, default_value_t = format!("[::]:{DEFAULT_PORT}"))]
        listen: String,
        /// Also accept calls from public addresses
        #[arg(long)]
        allow_public: bool,
        /// Save each call's results in this directory, and let clients upload theirs after the call
        #[arg(long, value_name = "DIRECTORY")]
        collect: Option<PathBuf>,
        /// Also save this machine's own WiFi interface's access point and signal (Linux)
        #[arg(long, requires = "collect")]
        wifi: Option<String>,
    },
    /// Make a call and report its quality
    Call {
        /// The server: host, host:port, or [fe80::1%interface]:port
        server: String,
        /// The kind of call; see `profiles`
        #[arg(long, short, default_value = "group")]
        profile: String,
        /// Length in seconds
        #[arg(long, short, default_value_t = 120, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_SECONDS)))]
        duration: u32,
        /// Also report this WiFi interface's access point and signal, every second (Linux)
        #[arg(long)]
        wifi: Option<String>,
        /// Write one JSON object per second, and a summary, to this file
        #[arg(long)]
        log: Option<PathBuf>,
        /// Do not upload the results to the server after the call
        #[arg(long)]
        no_upload: bool,
        /// Print only the seconds that a person would notice
        #[arg(long, short)]
        quiet: bool,
    },
    /// Show the kinds of call and their traffic
    Profiles,
}

/// Set by Ctrl-C, by termination, and when the terminal goes away. A second Ctrl-C exits at once.
#[cfg(unix)]
fn stop_flag() -> Result<Arc<AtomicBool>> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let flag: Arc<AtomicBool> = Arc::default();
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        // `nohup`, and `&` in a script, have signals ignored. Keep it that way.
        let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
        let known = unsafe { libc::sigaction(signal, std::ptr::null(), &mut old) } == 0;
        if known && old.sa_sigaction == libc::SIG_IGN {
            continue;
        }
        if signal == SIGINT {
            // Before the next handler, so that the first Ctrl-C only sets the flag. The others may
            // come twice by themselves.
            signal_hook::flag::register_conditional_shutdown(signal, 130, Arc::clone(&flag))?;
        }
        signal_hook::flag::register(signal, Arc::clone(&flag))?;
    }
    Ok(flag)
}

#[cfg(not(unix))]
fn stop_flag() -> Result<Arc<AtomicBool>> {
    Ok(Arc::default())
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Serve {
            listen,
            allow_public,
            collect,
            wifi,
        } => {
            let mut server = Server::bind(resolve(&listen)?, allow_public, true)?;
            if let Some(dir) = &collect {
                if let Some(interface) = &wifi {
                    wifi::read(interface)
                        .context("cannot read the WiFi connection; leave out --wifi")?;
                }
                server.collect(dir, wifi)?;
            }
            let stop = stop_flag()?;
            say!("waiting for calls on {}", server.local_addr()?);
            server.run(&stop)
        }
        Command::Call {
            server,
            profile,
            duration,
            wifi,
            log,
            no_upload,
            quiet,
        } => call(
            &server,
            &profile,
            duration,
            wifi.as_deref(),
            log.as_deref(),
            !no_upload,
            quiet,
        ),
        Command::Profiles => {
            for p in profile::PROFILES {
                println!("{:6} {}", p.name, p.about);
                for (direction, specs) in [("up", p.up), ("down", p.down)] {
                    let Load {
                        kbps,
                        packets_per_second,
                        mean_bytes,
                    } = profile::load(specs);
                    println!(
                        "       {direction:4} {kbps:6.0} kbps  {packets_per_second:4.0} packets/s  {mean_bytes:5.0} bytes/packet"
                    );
                }
            }
            Ok(())
        }
    }
}

/// Local wall-clock time, so that results can be matched with where the laptop was.
fn clock(epoch_s: u64) -> String {
    // The standard library has no time zones, and `date` is everywhere this runs.
    let local = |arg: &[&str]| {
        let out = std::process::Command::new("date")
            .args(arg)
            .arg("+%H:%M:%S")
            .output()
            .ok()?;
        let text = String::from_utf8(out.stdout).ok()?.trim().to_string();
        (out.status.success() && !text.is_empty()).then_some(text)
    };
    local(&["-d", &format!("@{epoch_s}")])
        .or_else(|| local(&["-r", &epoch_s.to_string()]))
        .unwrap_or_else(|| {
            format!(
                "{:02}:{:02}:{:02}Z",
                epoch_s / 3600 % 24,
                epoch_s / 60 % 60,
                epoch_s % 60
            )
        })
}

fn direction(b: Option<&Bucket>) -> String {
    match b {
        None => format!("{:>6} {:>7} {:>7}", "?", "", ""),
        Some(b) => format!(
            "{:5.1}% {:5.0}ms {:>7}",
            b.loss_percent(),
            f64::from(b.delay_p95) / 10.0,
            if b.freezes > 0 {
                format!("{}ms", b.freeze_ms)
            } else {
                "-".into()
            }
        ),
    }
}

/// One access point's letter in the output, to keep hardware addresses off the screen.
fn name_of(points: &mut Vec<String>, bssid: &str) -> String {
    let index = points.iter().position(|b| b == bssid).unwrap_or_else(|| {
        points.push(bssid.to_string());
        points.len() - 1
    });
    format!("AP{}", index + 1)
}

fn call(
    server: &str,
    profile: &str,
    seconds: u32,
    interface: Option<&str>,
    log: Option<&Path>,
    upload: bool,
    quiet: bool,
) -> Result<()> {
    let profile = profile::by_name(profile)
        .with_context(|| format!("no profile {profile:?}; run `meet-workload profiles`"))?;
    if let Some(interface) = interface {
        wifi::read(interface).context("cannot read the WiFi connection; leave out --wifi")?;
    }
    let mut log = match log {
        Some(path) => {
            Some(File::create(path).with_context(|| format!("cannot write {}", path.display()))?)
        }
        None => None,
    };
    let address = resolve(server)?;
    let client = Client::call(address, profile, seconds)?;
    let stop = stop_flag()?;
    let session = client.session();
    let began = now_s();
    say!(
        "{} call for {seconds} s, from {}",
        profile.name,
        clock(began)
    );
    say!(
        "{:8} {:>15} | {:>22} | {:>22} |",
        "",
        "round trip",
        "up: lost  delay  freeze",
        "down: lost delay freeze"
    );

    let mut points = Vec::new();
    let mut links: Vec<Option<Link>> = Vec::new();
    let mut printed = 0;
    loop {
        let over = client.is_over();
        let progress = client.progress();
        // One reading per second, at the index of that second.
        while let Some(interface) = interface
            && links.len() < seconds as usize
            && links.len() as u64 <= progress.elapsed.as_secs()
        {
            links.push(wifi::read(interface).ok().flatten());
        }
        while printed < progress.down.len() {
            // The server's results travel through the same network. Wait a little, not forever.
            let waited = progress
                .elapsed
                .saturating_sub(Duration::from_secs(printed as u64 + 3));
            if printed >= progress.up.len() && waited < Duration::from_secs(3) && !over {
                break;
            }
            print_second(
                &progress,
                printed,
                began,
                interface.map(|_| &links),
                &mut points,
                quiet,
            );
            printed += 1;
        }
        if over || stop.load(Relaxed) {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let progress = client.close();
    // Interrupted early: report what there is.
    let interrupted = stop.swap(false, Relaxed) && progress.down.len() < seconds as usize;
    let seconds = if interrupted {
        progress.down.len() as u32
    } else {
        seconds
    };
    links.truncate(seconds as usize);
    let results = render_log(
        &progress,
        session,
        began,
        profile.name,
        interface,
        &links,
        interrupted,
    );
    let logged = log.as_mut().map(|log| log.write_all(results.as_bytes()));
    // A copy stays here until the server has one. Nothing is printed before it is safe.
    let kept = match &logged {
        Some(Ok(())) => None,
        _ if upload || logged.is_some() => keep(began, session, results.as_bytes()),
        _ => None,
    };
    if interrupted {
        say!("interrupted; these are the results so far");
    }
    report(&progress, began, seconds, &links, &mut points);
    let mut uploaded = false;
    if upload {
        match &kept {
            Some(path) => say!(
                "uploading the results to the server; a copy is in {}",
                path.display()
            ),
            None => say!("uploading the results to the server"),
        }
        let notify = &mut |text: &str| say!("{text}");
        match collect::upload(address, session, results.as_bytes(), &stop, notify) {
            Ok(()) => {
                say!("results uploaded");
                uploaded = true;
            }
            Err(e) => say!("results not uploaded: {e:#}"),
        }
    }
    if let Some(path) = kept {
        if uploaded {
            let _ = std::fs::remove_file(path);
        } else {
            say!("results are in {}", path.display());
        }
    }
    match logged {
        Some(Err(e)) => Err(e).context("cannot write the log"),
        _ => Ok(()),
    }
}

/// Saves results that may have nowhere else to go.
fn keep(began: u64, session: u64, data: &[u8]) -> Option<PathBuf> {
    let name = format!("meet-workload-{began}-{session:016x}.jsonl");
    let mut problem = None;
    for dir in [PathBuf::from("."), std::env::temp_dir()] {
        let path = dir.join(&name);
        match collect::create_private(&path, data) {
            Ok(()) => return Some(path),
            Err(e) => problem = Some(e),
        }
    }
    if let Some(e) = problem {
        say!("cannot keep a copy of the results: {e:#}");
    }
    None
}

fn print_second(
    p: &Progress,
    k: usize,
    began: u64,
    links: Option<&Vec<Option<Link>>>,
    points: &mut Vec<String>,
    quiet: bool,
) {
    let (up, down) = (p.up.get(k), &p.down[k]);
    let bad = down.is_bad() || up.is_some_and(Bucket::is_bad);
    let mut wifi = String::new();
    if let Some(links) = links {
        let link = |i: usize| links.get(i).and_then(Option::as_ref);
        wifi = match link(k) {
            Some(l) => format!(
                "{} {:.0} MHz {} dBm",
                name_of(points, &l.bssid),
                l.freq_mhz,
                l.signal_dbm
            ),
            None => "no WiFi".into(),
        };
        if k > 0 && link(k - 1).map(|l| &l.bssid) != link(k).map(|l| &l.bssid) {
            wifi.push_str(" ROAM");
        }
    }
    if quiet && !bad && !wifi.ends_with("ROAM") {
        return;
    }
    let rtt = &p.rtt[k];
    let rtt = match (quantile(rtt, 0.5), quantile(rtt, 1.0)) {
        (Some(mid), Some(max)) => format!("{mid:5.1} <{max:5.0}ms"),
        _ => "no reply".into(),
    };
    say!(
        "{:8} {rtt:>15} | {} | {} | {}{wifi}",
        clock(began + k as u64),
        direction(up),
        direction(Some(down)),
        if bad { "BAD " } else { "" }
    );
}

fn render_log(
    p: &Progress,
    session: u64,
    began: u64,
    profile: &str,
    interface: Option<&str>,
    links: &[Option<Link>],
    interrupted: bool,
) -> String {
    let mut out = String::new();
    for (k, down) in p.down.iter().enumerate() {
        let row = serde_json::json!({
            "time": began + k as u64,
            "up": p.up.get(k),
            "down": down,
            "rtt_ms": p.rtt[k],
            "pings": p.sent_pings[k],
            "wifi": links.get(k).and_then(Option::as_ref),
        });
        out.push_str(&format!("{row}\n"));
    }
    let summary = serde_json::json!({
        "by": "client",
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "wifi": interface.map(wifi::details),
        "session": format!("{session:016x}"),
        "interrupted": interrupted,
        "profile": profile,
        "began": began,
        "up": summarize(&p.up),
        "down": summarize(&p.down),
        "skipped": { "client": p.skipped.0, "server": p.skipped.1 },
        "send_errors": { "client": p.errors.0, "server": p.errors.1 },
    });
    out.push_str(&format!("{summary}\n"));
    out
}

fn report(
    p: &Progress,
    began: u64,
    seconds: u32,
    links: &[Option<Link>],
    points: &mut Vec<String>,
) {
    say!();
    let line = |name: &str, s: &Summary| {
        say!(
            "{name}: {} of {} packets lost ({:.2}%), audio missing {:.2}%, frames damaged {:.2}%, {} freezes ({:.1} s), {} of {} seconds bad",
            s.lost,
            s.expected,
            s.loss_percent,
            s.audio_missing_percent,
            s.frames_damaged_percent,
            s.freezes,
            f64::from(s.freeze_ms) / 1000.0,
            s.bad_seconds,
            s.seconds
        );
        say!(
            "      added delay: 95% of packets within {:.0} ms in a typical second, {:.0} ms in the worst; longest silence {} ms; {} reordered",
            s.delay_p95_typical_ms,
            s.delay_p95_worst_ms,
            s.max_gap_ms,
            s.reordered
        );
    };
    line("up  ", &summarize(&p.up));
    line("down", &summarize(&p.down));
    if (p.up.len() as u32) < seconds {
        say!(
            "      the last {} seconds of results for up never arrived",
            seconds - p.up.len() as u32
        );
    }
    let mut rtt: Vec<f32> = p.rtt.iter().flatten().copied().collect();
    rtt.sort_by(f32::total_cmp);
    let sent: u32 = p.sent_pings.iter().sum();
    if let (Some(a), Some(b), Some(c), Some(d)) = (
        quantile(&rtt, 0.5),
        quantile(&rtt, 0.95),
        quantile(&rtt, 0.99),
        quantile(&rtt, 1.0),
    ) {
        say!(
            "round trip: median {a:.1} ms, 95% {b:.1} ms, 99% {c:.1} ms, max {d:.1} ms; {} of {sent} unanswered",
            sent as usize - rtt.len().min(sent as usize)
        );
    }
    for (name, client, server) in [
        (
            "skipped (a stalled computer, not the network)",
            p.skipped.0,
            p.skipped.1,
        ),
        ("send errors", p.errors.0, p.errors.1),
    ] {
        if client + server > 0 {
            say!("{name}: {client} here, {server} on the server; these also count as lost");
        }
    }
    let roams: Vec<String> = (1..links.len())
        .filter(|&k| links[k].as_ref().map(|l| &l.bssid) != links[k - 1].as_ref().map(|l| &l.bssid))
        .map(|k| {
            let to = links[k]
                .as_ref()
                .map_or("no WiFi".into(), |l| name_of(points, &l.bssid));
            format!("{} to {to}", clock(began + k as u64))
        })
        .collect();
    if !links.is_empty() {
        say!(
            "roaming: {}",
            if roams.is_empty() {
                "none".into()
            } else {
                roams.join(", ")
            }
        );
        for (i, bssid) in points.iter().enumerate() {
            say!("      AP{} is {bssid}", i + 1);
        }
    }
    let bad = (0..p.down.len())
        .filter(|&k| p.down[k].is_bad() || p.up.get(k).is_some_and(Bucket::is_bad))
        .map(|k| k as u32);
    let bad = runs(bad);
    if bad.is_empty() {
        say!("no bad seconds");
    }
    for (first, last) in bad {
        let pick = |list: &[Bucket]| {
            summarize(&list[list.len().min(first as usize)..list.len().min(last as usize + 1)])
                .loss_percent
        };
        say!(
            "bad: {} for {} s, lost {:.0}% up, {:.0}% down",
            clock(began + u64::from(first)),
            last - first + 1,
            pick(&p.up),
            pick(&p.down)
        );
    }
}
