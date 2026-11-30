//! What the commands do.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::pin::Pin;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use att_bgw320_config::actions::{NetworkTest, PingSummary, Prefer, Pressed, Reset, Step};
use att_bgw320_config::guard::ConnectionCheck;
use att_bgw320_config::health::judge;
use att_bgw320_config::monitor::Interval;
use att_bgw320_config::page::{Risk, button_risk};
use att_bgw320_config::settings::HIDDEN;
use att_bgw320_config::{AccessCode, Change, Error, Gateway, Guard, Guarded, Page, Snapshot};
use serde_json::json;

use super::print::ChangeResult;
use super::{
    AccessCodeCommand, Command, FormArgs, GuardArgs, MonitorArgs, ResetTarget, Session, SetArgs,
    SettingsCommand, TestArgs, parse_change, parse_step, print,
};

/// A restart takes a few minutes.
const RESTART_LIMIT: Duration = Duration::from_secs(15 * 60);
const RESTART_POLL: Duration = Duration::from_secs(5);

const CONNECTION_POLL: Duration = Duration::from_secs(1);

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
        Command::Pages | Command::Connection { .. } => unreachable!("handled without a gateway"),
        Command::Show { page } => print::document(&gateway.read(page).await?, json)?,
        Command::Settings(command) => return settings(&mut gateway, command, json).await,
        Command::Set(args) => return set(&mut gateway, &args, json).await,
        Command::Form(args) => form(&mut gateway, &args, json).await?,
        Command::Ping(args) => test(&mut gateway, NetworkTest::Ping, &args, json).await?,
        Command::Trace(args) => test(&mut gateway, NetworkTest::Traceroute, &args, json).await?,
        Command::Lookup(args) => test(&mut gateway, NetworkTest::Lookup, &args, json).await?,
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
            let done = access_code(&mut gateway, command, codes).await?;
            result(json, json!({ "accepted": true }), done)?;
        }
        Command::Capture { directory } => {
            let saved = capture(&mut gateway, &directory).await?;
            let text = format!(
                "Saved {saved} pages to {}. They contain secrets.",
                directory.display()
            );
            result(json, json!({ "saved": saved }), &text)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Shows when parts of the connection go down and come back.
pub async fn connection(host: &str, seconds: Option<u64>, json: bool) -> Result<()> {
    let (sender, mut changes) = tokio::sync::mpsc::unbounded_channel();
    for check in ConnectionCheck::defaults(host) {
        let sender = sender.clone();
        // One task per part, so that a slow one does not hide the others.
        tokio::spawn(async move {
            let mut known: Option<(bool, Instant)> = None;
            let mut ticks = tokio::time::interval(CONNECTION_POLL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                let began = Instant::now();
                let up = check.works().await;
                if known.is_some_and(|(before, _)| before == up) {
                    continue;
                }
                let lasted = known.map(|(_, since)| began - since);
                known = Some((up, began));
                if sender.send((check.name.clone(), up, lasted)).is_err() {
                    break;
                }
            }
        });
    }
    let mut stop = std::pin::pin!(stop_signal()?);
    let limit = async {
        match seconds {
            Some(seconds) => tokio::time::sleep(Duration::from_secs(seconds)).await,
            None => std::future::pending().await,
        }
    };
    let mut limit = std::pin::pin!(limit);
    loop {
        let (name, up, lasted) = tokio::select! {
            Some(change) = changes.recv() => change,
            () = &mut limit => return Ok(()),
            () = &mut stop => return Ok(()),
        };
        print::connection_change(&name, up, lasted, json);
    }
}

/// Prints what a command did.
fn result(json: bool, value: serde_json::Value, text: &str) -> Result<()> {
    if json {
        return print::json(&value);
    }
    print::out!("{text}");
    Ok(())
}

async fn test(gateway: &mut Gateway, test: NetworkTest, args: &TestArgs, json: bool) -> Result<()> {
    let prefer = if args.ipv6 {
        Prefer::Ipv6
    } else {
        Prefer::Ipv4
    };
    let output = gateway.network_test(test, &args.host, prefer).await?;
    let summary = PingSummary::parse(&output).filter(|_| test == NetworkTest::Ping);
    result(
        json,
        json!({ "output": output, "summary": summary }),
        &output,
    )
}

/// Creates files that only their owner can read.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    options
}

async fn monitor(gateway: &mut Gateway, args: &MonitorArgs, json: bool) -> Result<()> {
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
            let mut out = private(OpenOptions::new().write(true).create_new(true))
                .open(&file)
                .with_context(|| format!("cannot create {}", file.display()))?;
            writeln!(out, "{}", serde_json::to_string_pretty(&snapshot)?)?;
            let saved = snapshot.pages.len();
            let text = format!("Saved the settings of {saved} pages.");
            result(json, json!({ "saved": saved }), &text)?;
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
    let mut stop = std::pin::pin!(stop_signal()?);
    let saved = load_snapshot(file)?;
    let now = tokio::select! {
        now = gateway.snapshot() => now?,
        () = &mut stop => bail!("told to stop"),
    };
    let mut results = Vec::new();
    let mut changes: BTreeMap<Page, Vec<Change>> = BTreeMap::new();
    for diff in now.diff(&saved) {
        let page: Page = diff.page.parse()?;
        if only.is_some_and(|only| only != page) {
            continue;
        }
        let exists = now.pages.get(&diff.page).is_some_and(|page| {
            page.fields.contains_key(&diff.name) || page.inactive.contains_key(&diff.name)
        });
        let skip = match &diff.after {
            _ if diff.name == "entries" => Some("lists are not restored"),
            None => Some("it is not in the file"),
            Some(value) if value == HIDDEN => Some("secrets are not saved"),
            Some(_) if !exists => Some("the gateway does not have it"),
            Some(_) if page == Page::Dhcp && diff.name == "ipaddr" && !guard.no_guard => {
                Some("a guard cannot follow the gateway to another address. --no-guard changes it")
            }
            Some(_) => None,
        };
        match (skip, diff.after) {
            (None, Some(value)) => changes
                .entry(page)
                .or_default()
                .push(Change::new(&diff.name, value)),
            (why, _) => {
                let skipped = ChangeResult::Skipped {
                    page: diff.page,
                    name: diff.name,
                    why: why.unwrap_or_default().to_owned(),
                };
                if !json {
                    print::changed(&skipped);
                }
                results.push(skipped);
            }
        }
    }
    if dry_run {
        if json {
            let planned: Vec<_> = changes
                .iter()
                .flat_map(|(page, changes)| {
                    changes.iter().map(move |change| {
                        json!({ "page": page, "name": change.name, "value": change.value })
                    })
                })
                .collect();
            print::json(&json!({ "planned": planned, "skipped": results }))?;
        } else {
            for (page, changes) in &changes {
                print::planned(*page, changes);
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    let mut code = ExitCode::SUCCESS;
    let mut left: Vec<Page> = changes.keys().copied().collect();
    for (page, changes) in &changes {
        let stopped = tokio::select! {
            biased;
            () = &mut stop => true,
            () = std::future::ready(()) => false,
        };
        if stopped {
            print::note!("Told to stop.");
            code = ExitCode::FAILURE;
            break;
        }
        left.retain(|other| other != page);
        let (changed, go_on) = match change(gateway, *page, changes, guard, stop.as_mut()).await {
            Ok(changed) => {
                // Whatever is next would not go better without a connection, or after a stop.
                let go_on = matches!(changed, ChangeResult::Kept(_));
                (changed, go_on)
            }
            Err(error) => {
                // Other pages can still work, unless this is about the gateway as a whole.
                let go_on = match error.aftermath() {
                    Some(outcome) => outcome.is_good(),
                    None => matches!(
                        error,
                        Error::NoSuchField { .. }
                            | Error::FieldDisabled { .. }
                            | Error::InvalidValue { .. }
                            | Error::Unexpected { .. }
                            | Error::Unavailable { .. }
                    ),
                };
                let failed = ChangeResult::Failed {
                    page: *page,
                    error: error.chain(),
                };
                (failed, go_on)
            }
        };
        if !matches!(changed, ChangeResult::Kept(_)) {
            code = ExitCode::FAILURE;
        }
        if !json {
            print::changed(&changed);
        }
        results.push(changed);
        if !go_on {
            break;
        }
    }
    if !left.is_empty() {
        let left: Vec<_> = left.iter().map(ToString::to_string).collect();
        print::note!("These pages were not restored: {}.", left.join(", "));
    }
    if json {
        print::json(&results)?;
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
        let mut planned = Vec::new();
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
            if !json {
                let old = field.display();
                print::out!("{}.{}: {old:?} -> {value:?}", args.page, change.name);
            }
            planned.push(json!({
                "page": args.page,
                "name": change.name,
                "before": field.display(),
                "value": value,
            }));
        }
        if json {
            print::json(&json!({ "planned": planned }))?;
        }
        return Ok(ExitCode::SUCCESS);
    }
    let stop = std::pin::pin!(stop_signal()?);
    let changed = change(gateway, args.page, &changes, &args.guard, stop).await?;
    if json {
        print::json(&changed)?;
    } else {
        print::changed(&changed);
    }
    Ok(match changed {
        ChangeResult::Kept(_) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    })
}

/// Makes changes to a page, with or without a guard.
async fn change(
    gateway: &mut Gateway,
    page: Page,
    changes: &[Change],
    args: &GuardArgs,
    stop: Pin<&mut impl Future<Output = ()>>,
) -> Result<ChangeResult, Error> {
    if args.no_guard || !(args.guard || page.can_cut_connection()) {
        return gateway.apply(page, changes).await.map(ChangeResult::Kept);
    }
    let mut guard = Guard::for_page(page, gateway.host());
    if let Some(seconds) = args.hold {
        guard.hold = Duration::from_secs(seconds);
    }
    if let Some(seconds) = args.grace {
        guard.grace = Duration::from_secs(seconds);
    }
    let progress = |text: &str| print::note!("Guard: {text}.");
    let guarded = gateway
        .apply_guarded(page, changes, &guard, stop, progress)
        .await?;
    Ok(match guarded {
        Guarded::Kept(applied, _) => ChangeResult::Kept(applied),
        Guarded::Undone {
            reason, outcome, ..
        } => ChangeResult::Undone {
            page,
            reason,
            outcome,
        },
        _ => unreachable!("there are no other results"),
    })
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
        None => result(
            json,
            json!({ "submitted": true }),
            "Submitted. The gateway shows no page that this tool reads.",
        ),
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
    let uptime = gateway.system_info().await?.uptime;
    if let Pressed::Question(doc) = gateway.reset(reset).await? {
        let buttons: Vec<_> = doc
            .forms
            .iter()
            .flat_map(|form| form.buttons.iter().map(|button| button.name.as_str()))
            .collect();
        bail!(
            "the gateway asks for a confirmation, so nothing happened yet. Buttons: {}. To answer, use \
             `form reset` with the button for this reset, and then the button of the answer",
            buttons.join(", ")
        );
    }
    if !matches!(reset, Reset::Restart | Reset::Factory) {
        return result(
            json,
            json!({ "pressed": true }),
            "The gateway took the request.",
        );
    }
    print::note!("The gateway took the request. Waiting until it has restarted.");
    let took = gateway
        .wait_for_restart(uptime, RESTART_LIMIT, RESTART_POLL)
        .await?;
    let text = format!(
        "The gateway restarted, and answers again after {} s.",
        took.as_secs()
    );
    result(
        json,
        json!({ "pressed": true, "seconds": took.as_secs() }),
        &text,
    )
}

async fn access_code(
    gateway: &mut Gateway,
    command: AccessCodeCommand,
    (current, default): (Option<String>, Option<String>),
) -> Result<&'static str> {
    Ok(match command {
        AccessCodeCommand::Check => {
            gateway.check_access_code().await?;
            "The gateway accepts the access code."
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
            "The gateway accepts the new code. Update `access-code` in the configuration."
        }
        AccessCodeCommand::Reset { yes } => {
            ensure!(yes, "this replaces the access code. Confirm with --yes");
            let default = default.context("the configuration file has no `default-access-code`")?;
            gateway.reset_access_code(&AccessCode::new(default)).await?;
            "The gateway accepts the printed code. Update `access-code` in the configuration."
        }
    })
}

/// Saves all pages. Returns how many.
async fn capture(gateway: &mut Gateway, directory: &Path) -> Result<usize> {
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
        let path = directory.join(format!("{page}.html"));
        // A file that exists would keep its permissions.
        match fs::remove_file(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            result => result?,
        }
        private(OpenOptions::new().write(true).create_new(true))
            .open(&path)
            .and_then(|mut file| file.write_all(html.as_bytes()))
            .with_context(|| format!("cannot write {}", path.display()))?;
        saved += 1;
    }
    Ok(saved)
}
