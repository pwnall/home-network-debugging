//! What the commands do.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use att_bgw320_config::actions::{NetworkTest, PingSummary, Prefer, Reset, Step};
use att_bgw320_config::health::judge;
use att_bgw320_config::monitor::Interval;
use att_bgw320_config::page::{Risk, button_risk};
use att_bgw320_config::settings::HIDDEN;
use att_bgw320_config::{AccessCode, Change, Error, Gateway, Guard, Guarded, Page, Snapshot};

use super::{
    AccessCodeCommand, Command, FormArgs, GuardArgs, MonitorArgs, ResetTarget, Session, SetArgs,
    SettingsCommand, TestArgs, parse_change, parse_step, print,
};

/// A restart takes a few minutes.
const RESTART_LIMIT: Duration = Duration::from_secs(15 * 60);

/// A monitor keeps going when the gateway is away, and tries again at least this often.
const MONITOR_RETRY: Duration = Duration::from_secs(10);

pub async fn run(session: Session, command: Command) -> Result<ExitCode> {
    let Session {
        mut gateway,
        config,
        json,
    } = session;
    match command {
        Command::Status => print::status(&gateway.facts().await?, json)?,
        Command::Health { all } => {
            print::findings(&judge(&gateway.facts().await?), all, json)?;
        }
        Command::System => print::system(&gateway.system_info().await?, json)?,
        Command::Broadband => print::broadband(&gateway.broadband().await?, json)?,
        Command::Fiber => print::fiber(&gateway.fiber().await?, json)?,
        Command::Lan => print::lan(&gateway.lan().await?, json)?,
        Command::Devices => print::devices(&gateway.devices().await?, json)?,
        Command::Nat { all } => print::nat(&gateway.nat_table().await?, all, json)?,
        Command::Logs { last } => print::logs(&gateway.logs().await?, last, json)?,
        Command::Speed => print::speed(&gateway.speed_history().await?, json)?,
        Command::Monitor(args) => monitor(&mut gateway, &args, json).await?,
        Command::Pages => print::pages(json)?,
        Command::Show { page } => print::document(&gateway.read(page).await?, json)?,
        Command::Settings(command) => return settings(&mut gateway, command, json).await,
        Command::Set(args) => return set(&mut gateway, &args, json).await,
        Command::Form(args) => form(&mut gateway, &args, json).await?,
        Command::Ping(args) => {
            let output = test(&mut gateway, NetworkTest::Ping, &args).await?;
            match PingSummary::parse(&output) {
                Some(summary) if json => print::json(&summary)?,
                _ => println!("{output}"),
            }
        }
        Command::Trace(args) => {
            println!(
                "{}",
                test(&mut gateway, NetworkTest::Traceroute, &args).await?
            );
        }
        Command::Lookup(args) => {
            println!("{}", test(&mut gateway, NetworkTest::Lookup, &args).await?);
        }
        Command::Diagnose => print::checks(&gateway.diagnose().await?, json)?,
        Command::SpeedTest { yes } => {
            ensure!(
                yes,
                "this fills the Internet connection for about 20 seconds. Confirm with --yes"
            );
            print::speed(&gateway.speed_test().await?, json)?;
        }
        Command::Reset { what, yes } => reset(&mut gateway, what, yes, json).await?,
        Command::AccessCode(command) => {
            let codes = (config.access_code, config.default_access_code);
            access_code(&mut gateway, command, codes).await?;
        }
        Command::Capture { directory } => capture(&mut gateway, &directory).await?,
    }
    Ok(ExitCode::SUCCESS)
}

async fn test(gateway: &mut Gateway, test: NetworkTest, args: &TestArgs) -> Result<String> {
    let prefer = if args.ipv6 {
        Prefer::Ipv6
    } else {
        Prefer::Ipv4
    };
    Ok(gateway.network_test(test, &args.host, prefer).await?)
}

async fn monitor(gateway: &mut Gateway, args: &MonitorArgs, json: bool) -> Result<()> {
    let mut log = match &args.log {
        Some(path) => Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("cannot write to {}", path.display()))?,
        ),
        None => None,
    };
    let every = Duration::from_secs(args.every.max(1));
    let mut stop = std::pin::pin!(stop_signal()?);
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut previous = None;
    let mut taken = 0;
    while args.count.is_none_or(|count| taken < count) {
        tokio::select! {
            _ = ticks.tick() => {}
            () = &mut stop => break,
        }
        let sample = tokio::select! {
            sample = gateway.sample(args.nat) => sample,
            () = &mut stop => break,
        };
        taken += 1;
        let sample = match sample {
            Ok(sample) => sample,
            // Retrying a rejected code or taking more sessions would make things worse.
            Err(error @ (Error::AccessCodeRejected { .. } | Error::AccessCodeNeeded(_))) => {
                return Err(error.into());
            }
            Err(error) => {
                let message = format!("{:#}", anyhow::Error::from(error));
                print::monitor_failure(&message, json)?;
                if let Some(log) = &mut log {
                    let failure = print::failure_json(&message);
                    writeln!(log, "{failure}")?;
                }
                if every > MONITOR_RETRY {
                    ticks.reset_after(MONITOR_RETRY);
                }
                continue;
            }
        };
        if let Some(log) = &mut log {
            writeln!(log, "{}", serde_json::to_string(&sample)?)?;
        }
        let interval = previous
            .as_ref()
            .map(|previous| Interval::between(previous, &sample));
        print::sample(&sample, interval.as_ref(), args.quiet, json)?;
        previous = Some(sample);
    }
    Ok(())
}

async fn settings(gateway: &mut Gateway, command: SettingsCommand, json: bool) -> Result<ExitCode> {
    match command {
        SettingsCommand::Get { page } => print::settings(page, &gateway.read(page).await?, json)?,
        SettingsCommand::Save { file } => {
            let snapshot = gateway.snapshot().await?;
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut out = options
                .open(&file)
                .with_context(|| format!("cannot create {}", file.display()))?;
            writeln!(out, "{}", serde_json::to_string_pretty(&snapshot)?)?;
            println!("Saved the settings of {} pages.", snapshot.pages.len());
        }
        SettingsCommand::Diff { before, .. } => {
            let diffs = load_snapshot(&before)?.diff(&gateway.snapshot().await?);
            print::snapshot_diffs(&diffs, json)?;
        }
        SettingsCommand::Restore {
            file,
            page,
            dry_run,
            guard,
        } => return restore(gateway, &file, page, dry_run, &guard, json).await,
    }
    Ok(ExitCode::SUCCESS)
}

pub fn load_snapshot(path: &Path) -> Result<Snapshot> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("{} does not have saved settings", path.display()))
}

async fn restore(
    gateway: &mut Gateway,
    file: &Path,
    only: Option<Page>,
    dry_run: bool,
    guard: &GuardArgs,
    json: bool,
) -> Result<ExitCode> {
    let saved = load_snapshot(file)?;
    let diffs = gateway.snapshot().await?.diff(&saved);
    let mut changes: BTreeMap<String, Vec<Change>> = BTreeMap::new();
    for diff in &diffs {
        let skip = if diff.name == "entries" {
            Some("lists are not restored")
        } else if diff.after.as_deref() == Some(HIDDEN) {
            Some("secrets are not saved")
        } else if diff.after.is_none() {
            Some("it is not in the file")
        } else {
            None
        };
        if let Some(why) = skip {
            eprintln!("Skipping {}.{}: {why}.", diff.page, diff.name);
            continue;
        }
        if let Some(value) = &diff.after {
            changes
                .entry(diff.page.clone())
                .or_default()
                .push(Change::new(&diff.name, value));
        }
    }
    let mut code = ExitCode::SUCCESS;
    for (name, changes) in changes {
        let page: Page = name.parse()?;
        if only.is_some_and(|only| only != page) {
            continue;
        }
        if dry_run {
            print::planned(page, &changes);
            continue;
        }
        if !change(gateway, page, &changes, guard, json).await? {
            code = ExitCode::FAILURE;
        }
    }
    Ok(code)
}

async fn set(gateway: &mut Gateway, args: &SetArgs, json: bool) -> Result<ExitCode> {
    let changes: Vec<_> = args
        .changes
        .iter()
        .map(|text| parse_change(text))
        .collect::<Result<_>>()?;
    if args.dry_run {
        // Also finds misspelled names and values.
        let doc = gateway.read(args.page).await?;
        for change in &changes {
            let field = doc
                .forms
                .iter()
                .find_map(|form| form.field(&change.name))
                .with_context(|| format!("{} has no setting {:?}", args.page, change.name))?;
            let value = field.normalize(&change.value)?;
            let value = if field.is_secret() {
                HIDDEN.to_owned()
            } else {
                value.unwrap_or_else(|| "off".to_owned())
            };
            println!(
                "{}.{}: {:?} -> {value:?}",
                args.page,
                change.name,
                field.display()
            );
        }
        return Ok(ExitCode::SUCCESS);
    }
    Ok(
        if change(gateway, args.page, &changes, &args.guard, json).await? {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}

/// Makes changes. Returns whether they were kept.
async fn change(
    gateway: &mut Gateway,
    page: Page,
    changes: &[Change],
    args: &GuardArgs,
    json: bool,
) -> Result<bool> {
    if args.no_guard || !(args.guard || page.can_cut_connection()) {
        print::applied(&gateway.apply(page, changes).await?, json)?;
        return Ok(true);
    }
    let mut guard = Guard::for_page(page, gateway.host());
    if let Some(seconds) = args.hold {
        guard.hold = Duration::from_secs(seconds);
    }
    if let Some(seconds) = args.grace {
        guard.grace = Duration::from_secs(seconds);
    }
    let stop = stop_signal()?;
    let progress = |text: &str| eprintln!("Guard: {text}.");
    match gateway
        .apply_guarded(page, changes, &guard, stop, progress)
        .await?
    {
        Guarded::Kept(applied, _) => {
            print::applied(&applied, json)?;
            Ok(true)
        }
        Guarded::Undone {
            reason, outcome, ..
        } => {
            eprintln!("The change was undone: {reason}. {outcome}.");
            Ok(false)
        }
        _ => bail!("the guard ended in an unknown way"),
    }
}

/// Ends when the program is told to stop. Signals count from the time of the call.
fn stop_signal() -> Result<impl Future<Output = ()>> {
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

async fn form(gateway: &mut Gateway, args: &FormArgs, json: bool) -> Result<()> {
    let steps: Vec<_> = args
        .steps
        .iter()
        .map(|text| parse_step(text))
        .collect::<Result<_>>()?;
    for step in &steps {
        let Step::Press(button) = step else {
            continue;
        };
        let risk = button_risk(args.page, button);
        ensure!(
            args.yes || risk <= Risk::Changes,
            "{button} on {} {}. Confirm with --yes",
            args.page,
            match risk {
                Risk::Discards => "discards data",
                Risk::Disrupts => "interrupts the network",
                _ => "erases settings, or opens the network to others",
            }
        );
    }
    let shown = gateway.run_steps(args.page, &steps).await?;
    match shown.last() {
        Some(doc) => print::document(doc, json),
        None => {
            println!("Submitted. The gateway shows no page that this tool reads.");
            Ok(())
        }
    }
}

async fn reset(gateway: &mut Gateway, what: ResetTarget, yes: bool, json: bool) -> Result<()> {
    let reset = match what {
        ResetTarget::Address => Reset::Address,
        ResetTarget::Connection => Reset::Connection,
        ResetTarget::Restart => Reset::Restart,
        ResetTarget::WifiSettings => Reset::WifiSettings,
        ResetTarget::FirewallSettings => Reset::FirewallSettings,
        ResetTarget::Factory => Reset::Factory,
    };
    ensure!(
        yes,
        "this {}. Confirm with --yes",
        if reset.risk() == Risk::Dangerous {
            "erases settings"
        } else {
            "interrupts the Internet connection"
        }
    );
    if let Some(doc) = gateway.reset(reset).await? {
        print::document(&doc, json)?;
    }
    if matches!(reset, Reset::Restart | Reset::Factory) {
        let took = gateway.wait_until_back(RESTART_LIMIT).await?;
        println!("The gateway answers again after {} s.", took.as_secs());
    }
    Ok(())
}

async fn access_code(
    gateway: &mut Gateway,
    command: AccessCodeCommand,
    (current, default): (Option<String>, Option<String>),
) -> Result<()> {
    match command {
        AccessCodeCommand::Check => {
            gateway.check_access_code().await?;
            println!("The gateway accepts the access code.");
        }
        AccessCodeCommand::Change { yes } => {
            ensure!(yes, "this changes the access code. Confirm with --yes");
            let current = current.context("the configuration file has no `access-code`")?;
            let mut new = String::new();
            std::io::stdin().read_to_string(&mut new)?;
            let new = new.trim_end_matches(['\r', '\n']);
            ensure!(
                (8..=32).contains(&new.chars().count()),
                "the standard input does not have a code of 8 to 32 characters"
            );
            gateway
                .set_access_code(&AccessCode::new(current), &AccessCode::new(new))
                .await?;
            println!(
                "The gateway accepts the new code. Update `access-code` in the configuration."
            );
        }
        AccessCodeCommand::Reset { yes } => {
            ensure!(yes, "this replaces the access code. Confirm with --yes");
            let default = default.context("the configuration file has no `default-access-code`")?;
            gateway.reset_access_code(&AccessCode::new(default)).await?;
            println!(
                "The gateway accepts the printed code. Update `access-code` in the configuration."
            );
        }
    }
    Ok(())
}

async fn capture(gateway: &mut Gateway, directory: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(directory)
        .with_context(|| format!("cannot create {}", directory.display()))?;
    let mut saved = 0;
    for &page in Page::ALL {
        if page == Page::Login || !gateway.can_read(page) {
            continue;
        }
        let html = gateway.read_html(page).await?;
        fs::write(directory.join(format!("{page}.html")), html)?;
        saved += 1;
    }
    println!(
        "Saved {saved} pages to {}. They contain secrets.",
        directory.display()
    );
    Ok(())
}
