//! What the commands do that change something.
//!
//! Each shows first what it would do. Without `--yes`, that is all: the client is then not even able to send a
//! change.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::{Read, Write};
use std::path::Path;
use std::pin::Pin;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use connection_check::ConnectionCheck;
use serde_json::{Value, json};
use trendnet_teg3102ws_config::actions::{AddressChange, check_password};
use trendnet_teg3102ws_config::area::Risk;
use trendnet_teg3102ws_config::clock::Target;
use trendnet_teg3102ws_config::firmware::{Newest, Place, Version, older_risks};
use trendnet_teg3102ws_config::settings::SnapshotDiff;
use trendnet_teg3102ws_config::{
    Area, Change, Consent, Error, Guard, Guarded, Identity, Password, Plan, PortId, Snapshot,
    Switch, parse_ports,
};

use super::commands::{create, load_snapshot, stop_signal};
use super::print::ChangeResult;
use super::{
    AddressCommand, ChangeArgs, ClockCommand, Command, FlashCommand, PasswordCommand,
    SHORTEST_WATCH, Session, SetArgs, SettingsCommand, UnfinishedCommand, parse_network, print,
};

pub async fn run(session: &mut Session, command: Command) -> Result<ExitCode> {
    let json = session.json;
    if let Some(args) = command.change_args()
        && !session.fake
    {
        args.check()?;
    }
    let checks = if session.fake {
        session.config.checks()
    } else {
        // Asked through the routes of this computer, which is what other programs do.
        let internet = ConnectionCheck::internet();
        session
            .config
            .checks()
            .into_iter()
            .chain(internet)
            .collect()
    };
    let Some(switch) = session.switches.first_mut() else {
        bail!("no switch was chosen");
    };
    match command {
        Command::Set(SetArgs {
            target,
            assignments,
            change,
        }) => {
            let changes = Change::parse(&target, &assignments)?;
            set(switch, &changes, &change, checks, json).await
        }
        Command::Eee { ports, change, .. } => {
            let changes = Change::parse(&format!("eee.{ports}"), &["enable=off"])?;
            set(switch, &changes, &change, checks, json).await
        }
        Command::Settings(SettingsCommand::Restore { file, area, change }) => {
            restore(switch, &file, &area, &change, checks, json).await
        }
        Command::Unfinished(command) => unfinished(switch, command, checks, json).await,
        Command::Flash(command) => flash(switch, command, json).await,
        Command::CableTest {
            port,
            yes,
            i_know,
            force_own_port,
        } => {
            switch.check_cable_test(port, force_own_port).await?;
            if !yes || !i_know {
                let what = format!(
                    "This tests the cable at port {port}. The only time that this was tried, the switch crashed, \
                     and everything at its ports was cut off for a minute. It needs --i-know, too"
                );
                return unconfirmed(switch, &what, json).await;
            }
            let test = switch.cable_test(port, force_own_port).await?;
            print::cable_test(&switch.identity().await?, &test, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::ClearCounters { ports, yes } => {
            let ports: BTreeSet<PortId> = match ports {
                Some(ports) => parse_ports(&ports)?,
                None => switch
                    .counters()
                    .await?
                    .iter()
                    .map(|counters| counters.port)
                    .collect(),
            };
            if !yes {
                let what = format!("This clears the counters of {} ports", ports.len());
                return unconfirmed(switch, &what, json).await;
            }
            switch.clear_counters(&ports).await?;
            let names: Vec<_> = ports.iter().map(ToString::to_string).collect();
            let text = format!("Cleared the counters of these ports: {}.", names.join(","));
            let switch = switch.identity().await?;
            print::done(&switch, json, json!({ "cleared": ports }), &text)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Restart { yes } => restart(switch, yes, json).await,
        Command::Clock {
            command: Some(ClockCommand::Set { yes, dry_run }),
        } => set_clock(switch, yes, dry_run, json).await,
        Command::Password(PasswordCommand::Change { yes }) => {
            change_password(switch, yes, json).await
        }
        Command::Address(AddressCommand::Set {
            address,
            gateway,
            yes,
            dry_run,
        }) => {
            let (ip, prefix) = parse_network(&address)?;
            let change = AddressChange {
                ip,
                prefix,
                gateway,
            };
            set_address(switch, &change, yes, dry_run, json).await
        }
        _ => bail!("this command is not implemented"),
    }
}

/// Says what a command would do, and that it did not.
async fn unconfirmed(switch: &mut Switch, what: &str, json: bool) -> Result<ExitCode> {
    let identity = switch.recognize().await?;
    if json {
        print::json(&json!({ "sent": false, "switch": identity, "what": what }))?;
    } else {
        print::out!("{what}.");
        print::out!("switch: {identity}");
    }
    not_confirmed();
    Ok(ExitCode::FAILURE)
}

fn not_confirmed() {
    print::note!("Nothing was changed. Confirm with --yes.");
}

async fn set(
    switch: &mut Switch,
    changes: &[Change],
    args: &ChangeArgs,
    checks: Vec<ConnectionCheck>,
    json: bool,
) -> Result<ExitCode> {
    // From the start, so that a signal does not end the program in the middle.
    let mut stop = std::pin::pin!(stop_signal()?);
    let plan = tokio::select! {
        plan = switch.plan(changes, args.consent()) => plan?,
        () = &mut stop => bail!("told to stop"),
    };
    make(switch, &plan, args, checks, stop, json).await
}

/// Makes a plan if that is confirmed, and shows it otherwise.
async fn make(
    switch: &mut Switch,
    plan: &Plan,
    args: &ChangeArgs,
    checks: Vec<ConnectionCheck>,
    stop: Pin<&mut impl Future<Output = ()>>,
    json: bool,
) -> Result<ExitCode> {
    if !args.yes {
        if json {
            print::json(&json!({ "sent": false, "planned": plan }))?;
        } else {
            print::plan(plan);
        }
        if args.dry_run || plan.is_empty() {
            return Ok(ExitCode::SUCCESS);
        }
        not_confirmed();
        return Ok(ExitCode::FAILURE);
    }
    if !plan.is_empty() {
        print::announce(plan);
    }
    let result = change(switch, plan, args, checks, stop).await?;
    if json {
        print::json(&result)?;
    } else {
        print::changed(&result);
    }
    Ok(if result.is_kept() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Makes the changes of a plan, with or without a guard.
async fn change(
    switch: &mut Switch,
    plan: &Plan,
    args: &ChangeArgs,
    checks: Vec<ConnectionCheck>,
    stop: Pin<&mut impl Future<Output = ()>>,
) -> Result<ChangeResult, Error> {
    let progress = |text: &str| print::note!("{text}.");
    let guarded = !args.no_guard && (args.guard || plan.risk >= Risk::LinkReset);
    if !guarded || plan.is_empty() {
        let applied = switch.apply(plan, stop, progress).await?;
        return Ok(ChangeResult::Kept {
            applied,
            guard: None,
        });
    }
    let mut guard = Guard::for_risk(plan.risk, checks);
    if let Some(seconds) = args.hold {
        guard.hold = Duration::from_secs(seconds);
    }
    if let Some(seconds) = args.grace {
        guard.grace = Duration::from_secs(seconds);
    }
    let areas: BTreeSet<_> = plan.steps.iter().map(|step| step.area.name()).collect();
    let area = areas.into_iter().collect::<Vec<_>>().join(", ");
    Ok(
        match switch.apply_guarded(plan, &guard, stop, progress).await? {
            Guarded::Kept(applied, report) => ChangeResult::Kept {
                applied,
                guard: Some(report),
            },
            Guarded::Undone {
                reason,
                outcome,
                still_wrong,
                report,
            } => ChangeResult::Undone {
                switch: plan.switch.clone(),
                area,
                reason,
                outcome,
                still_wrong,
                guard: report,
            },
            _ => ChangeResult::Failed {
                switch: plan.switch.clone(),
                area,
                error: "the result is not known".to_owned(),
                outcome: None,
            },
        },
    )
}

impl Command {
    fn change_args(&self) -> Option<&ChangeArgs> {
        match self {
            Self::Set(SetArgs { change, .. })
            | Self::Eee { change, .. }
            | Self::Unfinished(UnfinishedCommand::Undo { change })
            | Self::Settings(SettingsCommand::Restore { change, .. }) => Some(change),
            _ => None,
        }
    }
}

impl ChangeArgs {
    /// Refuses times in which nothing can be told.
    fn check(&self) -> Result<()> {
        for (name, seconds) in [("--hold", self.hold), ("--grace", self.grace)] {
            ensure!(
                seconds.is_none_or(|seconds| seconds >= SHORTEST_WATCH),
                "{name} has to be {SHORTEST_WATCH} at least, as a reset of a link takes up to 40 seconds"
            );
        }
        Ok(())
    }

    fn consent(&self) -> Consent {
        Consent {
            own_port: self.force_own_port,
            danger: self.i_know,
        }
    }
}

async fn unfinished(
    switch: &mut Switch,
    command: UnfinishedCommand,
    checks: Vec<ConnectionCheck>,
    json: bool,
) -> Result<ExitCode> {
    let identity = switch.recognize().await?;
    let left = switch.unfinished().await?;
    let Some(left) = left else {
        print::unfinished(&identity, None, json)?;
        return Ok(ExitCode::SUCCESS);
    };
    match command {
        UnfinishedCommand::Show => {
            print::unfinished(&identity, Some(&left), json)?;
            Ok(ExitCode::SUCCESS)
        }
        _ if left.running => bail!(Error::Busy),
        UnfinishedCommand::Accept { yes: false } => {
            let what = "This takes the settings for what they should be";
            if !json {
                print::unfinished(&identity, Some(&left), false)?;
            }
            unconfirmed(switch, what, json).await
        }
        UnfinishedCommand::Accept { .. } => {
            switch.accept_unfinished().await?;
            let text =
                "The settings stay as they are. What is not saved to flash is in `flash status`.";
            print::done(&identity, json, json!({ "accepted": true }), text)?;
            Ok(ExitCode::SUCCESS)
        }
        UnfinishedCommand::Undo { change } => {
            let mut stop = std::pin::pin!(stop_signal()?);
            let (changes, impossible) = left.changes.undo();
            for (name, why) in impossible {
                print::note!("{name} cannot be put back: {why}.");
            }
            let plan = tokio::select! {
                plan = switch.plan(&changes, change.consent()) => plan?.finishing(),
                () = &mut stop => bail!("told to stop"),
            };
            let code = make(switch, &plan, &change, checks, stop, json).await?;
            if plan.is_empty() && change.yes {
                // There was nothing to make, which would have said that it is over.
                switch.accept_unfinished().await?;
            } else if plan.is_empty() {
                print::note!("Nothing is left of the changes. --yes forgets about them.");
            }
            Ok(code)
        }
    }
}

/// The difference between a stored file and the switch, in a form that can be made.
struct Restoring {
    switch: Identity,
    results: Vec<ChangeResult>,
    plans: Vec<(Area, Plan)>,
}

impl Restoring {
    /// Plans how to make differences go away.
    async fn plan(
        &mut self,
        switch: &mut Switch,
        diffs: Vec<SnapshotDiff>,
        only: &[Area],
        args: &ChangeArgs,
    ) {
        let mut changes: BTreeMap<Area, Vec<Change>> = BTreeMap::new();
        for diff in diffs {
            let area = diff.area.parse::<Area>().ok();
            if !only.is_empty() && !area.is_some_and(|area| only.contains(&area)) {
                continue;
            }
            let change = match area {
                // A way in that somebody closed is not opened by accident.
                Some(Area::Cli) if only.is_empty() => Err("it needs --area cli"),
                _ => diff.change(),
            };
            match change {
                Ok(change) => changes.entry(change.area).or_default().push(change),
                Err(why) => self.results.push(ChangeResult::Skipped {
                    switch: self.switch.clone(),
                    area: diff.area,
                    name: diff.name,
                    why: why.to_owned(),
                }),
            }
        }
        for (area, changes) in &changes {
            match switch.plan(changes, args.consent()).await {
                Ok(plan) if plan.is_empty() => {}
                Ok(plan) => self.plans.push((*area, plan)),
                Err(error) => {
                    let result = self.failed(area.name(), &error.reason(), None);
                    self.results.push(result);
                }
            }
        }
        // The harmless ones first, as a failure can end the work. The modes of spanning tree before its ports.
        self.plans.sort_by_key(|(area, plan)| (plan.risk, *area));
    }

    fn failed(&self, area: &str, error: &str, outcome: Option<&Error>) -> ChangeResult {
        ChangeResult::Failed {
            switch: self.switch.clone(),
            area: area.to_owned(),
            error: error.to_owned(),
            outcome: outcome.and_then(|error| error.aftermath().cloned()),
        }
    }
}

/// Areas of a stored file that the switch does not have now, and why. Their settings cannot be compared, so they may
/// be wrong.
fn not_there(saved: &Snapshot, now: &Snapshot, only: &[Area]) -> BTreeMap<String, String> {
    let mut missing = saved.compare(now).only_first;
    missing
        .retain(|area, _| only.is_empty() || area.parse().is_ok_and(|area| only.contains(&area)));
    missing
}

async fn restore(
    switch: &mut Switch,
    file: &Path,
    only: &[Area],
    args: &ChangeArgs,
    checks: Vec<ConnectionCheck>,
    json: bool,
) -> Result<ExitCode> {
    let mut stop = std::pin::pin!(stop_signal()?);
    let saved = load_snapshot(file)?;
    let identity = switch.recognize().await?;
    match (saved.mac, identity.mac) {
        (Some(saved), Some(found)) if saved == found => {}
        (Some(saved), Some(found)) => bail!(Error::WrongSwitch {
            expected: saved,
            found,
        }),
        _ => bail!(
            "{} does not say which switch it is from, so it is not restored",
            file.display()
        ),
    }
    let mut work = Restoring {
        switch: identity,
        results: Vec::new(),
        plans: Vec::new(),
    };
    let planned = async {
        let now = switch.snapshot().await?;
        work.plan(switch, now.compare(&saved).settings, only, args)
            .await;
        Ok::<_, Error>(not_there(&saved, &now, only))
    };
    let mut missing = tokio::select! {
        planned = planned => planned?,
        () = &mut stop => bail!("told to stop"),
    };
    if !json {
        work.results.iter().for_each(print::changed);
    }
    if !args.yes {
        for (area, why) in &missing {
            print::note!(
                "NOT COMPARED: {area}, as the switch does not have it now ({why}). It is looked at again once the \
                 others are restored."
            );
        }
        if json {
            let plans: Vec<_> = work.plans.iter().map(|(_, plan)| plan).collect();
            print::json(&json!({
                "sent": false, "planned": plans, "other": work.results, "not_compared": missing,
            }))?;
        } else {
            for (_, plan) in &work.plans {
                print::plan(plan);
            }
            if work.plans.is_empty() && missing.is_empty() {
                print::out!("There is nothing to restore.");
            }
        }
        if (args.dry_run || work.plans.is_empty()) && missing.is_empty() {
            return Ok(ExitCode::SUCCESS);
        }
        if !args.dry_run {
            not_confirmed();
        }
        return Ok(ExitCode::FAILURE);
    }
    // Restoring one area can make another one appear, as spanning tree does with its ports.
    let mut go_on = restore_planned(switch, &mut work, args, &checks, stop.as_mut(), json).await;
    if go_on && !missing.is_empty() {
        let again = async {
            let now = switch.snapshot().await?;
            let diffs = now.compare(&saved).settings;
            let appeared = diffs
                .into_iter()
                .filter(|diff| missing.contains_key(&diff.area))
                .collect();
            let reported = work.results.len();
            work.plan(switch, appeared, only, args).await;
            Ok::<_, Error>((not_there(&saved, &now, only), reported))
        };
        let again = tokio::select! {
            again = again => Some(again),
            () = &mut stop => None,
        };
        match again {
            Some(Ok((left, reported))) => {
                missing = left;
                if !json {
                    work.results.iter().skip(reported).for_each(print::changed);
                }
                go_on =
                    restore_planned(switch, &mut work, args, &checks, stop.as_mut(), json).await;
            }
            Some(Err(error)) => {
                let result = work.failed("what is left", &error.chain(), None);
                if !json {
                    print::changed(&result);
                }
                work.results.push(result);
                go_on = false;
            }
            None => {
                print::note!("Told to stop.");
                go_on = false;
            }
        }
    }
    for (area, why) in &missing {
        let error = format!("not restored, as the switch does not have it now ({why})");
        let result = work.failed(area, &error, None);
        if !json {
            print::changed(&result);
        }
        work.results.push(result);
    }
    if !work.plans.is_empty() {
        let left: Vec<_> = work.plans.iter().map(|(area, _)| area.name()).collect();
        print::note!("These areas were not restored: {}.", left.join(", "));
    }
    if json {
        print::json(&work.results)?;
    }
    let bad = |result: &ChangeResult| {
        !matches!(
            result,
            ChangeResult::Kept { .. } | ChangeResult::Skipped { .. }
        )
    };
    Ok(if go_on && !work.results.iter().any(bad) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// Makes the plans of a restore. Returns whether it makes sense to go on. The ones that were not made stay.
async fn restore_planned(
    switch: &mut Switch,
    work: &mut Restoring,
    args: &ChangeArgs,
    checks: &[ConnectionCheck],
    mut stop: Pin<&mut impl Future<Output = ()>>,
    json: bool,
) -> bool {
    while !work.plans.is_empty() {
        let stopped = tokio::select! {
            biased;
            () = &mut stop => true,
            () = std::future::ready(()) => false,
        };
        if stopped {
            print::note!("Told to stop.");
            return false;
        }
        let (area, plan) = work.plans.remove(0);
        print::announce(&plan);
        let made = change(switch, &plan, args, checks.to_vec(), stop.as_mut()).await;
        let (result, go_on) = match made {
            // Whatever is next would not go better without a network, or after a stop.
            Ok(result) => {
                let go_on = result.is_kept();
                (result, go_on)
            }
            // Other areas can still work, unless this is about the switch as a whole.
            Err(error) => {
                let go_on = match error.aftermath() {
                    Some(outcome) => outcome.is_good() && !matches!(error, Error::Stopped { .. }),
                    None => matches!(
                        error,
                        Error::Outdated { .. } | Error::Unavailable { .. } | Error::Answer { .. }
                    ),
                };
                let result = work.failed(area.name(), &error.chain(), Some(&error));
                (result, go_on)
            }
        };
        if !json {
            print::changed(&result);
        }
        work.results.push(result);
        if !go_on {
            return false;
        }
    }
    true
}

async fn flash(switch: &mut Switch, command: FlashCommand, json: bool) -> Result<ExitCode> {
    match command {
        FlashCommand::Status => {
            let identity = switch.recognize().await?;
            print::flash_status(&identity, &switch.flash_status().await?, json)?;
        }
        FlashCommand::Save { yes: false, .. } => {
            let identity = switch.recognize().await?;
            let status = switch.flash_status().await?;
            if !json {
                print::flash_status(&identity, &status, false)?;
            }
            let what = "This saves the running settings to flash, also what others changed";
            return unconfirmed(switch, what, json).await;
        }
        FlashCommand::Save {
            compare,
            unverified,
            ..
        } => {
            let saved = match unverified {
                true => switch.save_unverified_to_flash(compare).await?,
                false => switch.save_to_flash(compare).await?,
            };
            print::saved(&switch.identity().await?, &saved, json)?;
        }
        FlashCommand::Backup { yes: false, .. } => {
            let what =
                "This has the switch write its flash to a file with the password, and downloads it";
            return unconfirmed(switch, what, json).await;
        }
        FlashCommand::Backup { file, .. } => {
            let identity = switch.recognize().await?;
            let contents = switch.backup().await?;
            create(&file)?
                .write_all(&contents)
                .with_context(|| format!("cannot write {}", file.display()))?;
            let bytes = contents.len();
            let text = format!(
                "Stored {bytes} bytes in {}. They have the password.",
                file.display()
            );
            print::done(&identity, json, json!({ "bytes": bytes }), &text)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn restart(switch: &mut Switch, yes: bool, json: bool) -> Result<ExitCode> {
    let identity = switch.recognize().await?;
    let status = (switch.unfinished().await?, switch.unsaved().await?);
    let lost: Vec<_> = [
        status.0.map(|unfinished| unfinished.changes.list()),
        status.1.map(|unsaved| unsaved.list()),
    ]
    .into_iter()
    .flatten()
    .flatten()
    .collect();
    if !lost.is_empty() {
        print::note!("These changes are not saved to flash, and would be lost:");
        for change in lost {
            print::note!("  {change}");
        }
    }
    let mut is_other = false;
    // The partition for the next start may have been chosen on the web page, by somebody who did not restart.
    if let Ok(partitions) = switch.partitions().await
        && let Some(active) = partitions.active
    {
        let running = identity.firmware.as_deref().unwrap_or("unknown");
        let next = partitions.get(active);
        let version = Version::parse(running);
        if next.parsed_version().is_none() || next.parsed_version() != version {
            print::note!("THE SWITCH RUNS {running}, AND WOULD START PARTITION {active}: {next}.");
            is_other = true;
        }
        let saved_by = (Place::Saved, switch.saved_by()?);
        let newest = Newest::of([(Place::Runs, version), saved_by]);
        for risk in older_risks(next.parsed_version(), newest) {
            print::note!("WARNING: {risk}.");
        }
    }
    if !yes {
        if let Some(why) = switch.why_not_restart().await? {
            bail!("the switch must not be restarted now, and --yes would not change that: {why}");
        }
        let what = "This restarts the switch, which cuts off everything at its ports for a minute or two. What \
                    was not saved to flash is lost";
        return unconfirmed(switch, what, json).await;
    }
    let took = switch
        .restart(|text| print::note!("{text}."))
        .await?
        .as_secs();
    let verify = match is_other {
        true => format!(
            " Save nothing to flash before `firmware verify -s {}` says that all is good.",
            identity.key
        ),
        false => String::new(),
    };
    let text = format!("The switch restarted, and answers again after {took} s.{verify}");
    let value = json!({ "restarted": true, "seconds": took });
    print::done(&identity, json, value, &text)?;
    Ok(ExitCode::SUCCESS)
}

async fn set_clock(switch: &mut Switch, yes: bool, dry_run: bool, json: bool) -> Result<ExitCode> {
    // First, so that the switch is not even asked if this computer's clock is wrong.
    let target = Target::now()?;
    let plan = switch.plan_clock(&target).await?;
    if !yes {
        if json {
            print::json(&json!({ "sent": false, "planned": plan }))?;
        } else {
            print::clock_plan(&plan);
        }
        if dry_run || plan.is_empty() {
            return Ok(ExitCode::SUCCESS);
        }
        not_confirmed();
        return Ok(ExitCode::FAILURE);
    }
    if !plan.is_empty() {
        print::announce_clock(&plan);
    }
    // Signals are not looked at, as nothing would be put back, and nobody would know what came of it.
    let _signals = stop_signal()?;
    let set = switch
        .set_clock(&plan, |text| print::note!("{text}."))
        .await?;
    print::clock_set(&set, json)?;
    Ok(ExitCode::SUCCESS)
}

async fn change_password(switch: &mut Switch, yes: bool, json: bool) -> Result<ExitCode> {
    if !yes {
        return unconfirmed(switch, "This changes the password", json).await;
    }
    let mut new = String::new();
    std::io::stdin()
        .read_to_string(&mut new)
        .context("cannot read the new password from the standard input")?;
    let new = new.trim_end_matches(['\r', '\n']);
    if let Err(why) = check_password(new) {
        bail!("the standard input does not have a usable password: {why}");
    }
    // Signals are not looked at, as nobody would know which password there is.
    let _signals = stop_signal()?;
    let identity = switch.recognize().await?;
    switch.change_password(&Password::new(new)).await?;
    print::done(
        &identity,
        json,
        json!({ "changed": true }),
        "The switch accepts the new password. Put it into `password` in the configuration file now: five tries \
         with the old one lock all logins. It is not saved to flash, so a power cycle brings the old one back. \
         `flash save --yes` saves it.",
    )?;
    Ok(ExitCode::SUCCESS)
}

async fn set_address(
    switch: &mut Switch,
    change: &AddressChange,
    yes: bool,
    dry_run: bool,
    json: bool,
) -> Result<ExitCode> {
    let diffs = switch.plan_address(change).await?;
    let identity = switch.identity().await?;
    if diffs.is_empty() {
        let text = "The switch already has this address.";
        print::done(
            &identity,
            json,
            json!({ "sent": false, "planned": [] }),
            text,
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    if !yes {
        if json {
            print::json(&json!({ "sent": false, "switch": identity, "planned": diffs }))?;
        } else {
            print::out!("switch: {identity}");
            print::diffs(&diffs);
        }
        if dry_run {
            return Ok(ExitCode::SUCCESS);
        }
        not_confirmed();
        return Ok(ExitCode::FAILURE);
    }
    ensure!(
        switch.route().interface().is_some(),
        "the network adapter is not known. Choose it with --interface"
    );
    // Signals are not looked at, as nobody would know where the switch is.
    let _signals = stop_signal()?;
    let moved = switch
        .change_address(change, |text| print::note!("{text}."))
        .await?;
    let route = moved.route().to_string();
    let text = format!(
        "The switch answers at {route}. Put the address into `ip` in the configuration file. It is not saved to \
         flash, so a power cycle brings the old one back. `flash save --yes` saves it."
    );
    let value: Value = json!({ "changed": true, "route": route });
    print::done(&identity, json, value, &text)?;
    Ok(ExitCode::SUCCESS)
}
