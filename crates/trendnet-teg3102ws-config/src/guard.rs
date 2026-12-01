//! Changes that are undone if they do harm.
//!
//! The computer that changes the switch usually reaches the Internet through it, in a way: over WiFi, through
//! a Nest unit that is wired to the switch. A wrong setting can cut off whoever made the change, and nobody is
//! left to undo it. So a guarded change runs to its end on this computer.
//!
//! That the Internet still works is not enough. A Nest unit that loses its cable goes on over WiFi, and all that
//! can be seen from here is that calls get worse. So the guard also asks the switch: ports have to be up and not
//! slower than before, the same devices have to be at the same ports, spanning tree must not block what it forwarded
//! before, and there must not be errors.
//!
//! Undoing a change can reset links again, so a false alarm makes an outage twice as long. What can get worse at home
//! without the change, such as a television that is turned off, is only looked at where the change could be the
//! reason, and where Nest units and the other switch are. What gets better is never a reason.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep};

use connection_check::working;
pub use connection_check::{ConnectionCheck, Probe, WatchReport};

use crate::area::{Area, Risk};
use crate::client::Switch;
use crate::error::{Aftermath, Error, Result, list};
use crate::mac::Mac;
use crate::port::PortId;
use crate::settings::{Applied, Plan, Step, Stop};
use crate::status::root_of;

/// How often the switch can refuse to have old settings back.
const UNDO_REFUSALS: u32 = 5;

/// How many frames with errors a port may have after a change. A link that comes up has a few.
const TOO_MANY_ERRORS: u64 = 10;

/// At how many looks there have to be new ones. Fewer are a burst that is over.
const LOOKS_WITH_ERRORS: u32 = 3;

/// How many looks in a row have to be bad, however long they took. One can be a slow answer.
const BAD_LOOKS: u32 = 2;

/// How often something that was good again can fail again.
const MOST_RELAPSES: u32 = 3;

/// How far, in seconds, the switch's uptime can be behind this computer's clock without meaning a restart.
const UPTIME_TOLERANCE: f64 = 30.0;

/// How long a change is watched, and how.
#[derive(Debug, Clone)]
pub struct Guard {
    /// How long everything has to work after the change. The last part of it without a break.
    pub hold: Duration,
    /// How long something can fail before the change is undone. Undoing resets the links again, so this must
    /// be longer than a reset takes.
    pub grace: Duration,
    /// What has to work, besides what the switch says.
    pub checks: Vec<ConnectionCheck>,
}

impl Guard {
    /// A guard for changes with a risk.
    ///
    /// A reset of a link loses packets for up to 40 seconds. The mesh takes longer to get used to other paths.
    #[must_use]
    pub fn for_risk(risk: Risk, checks: Vec<ConnectionCheck>) -> Self {
        let (hold, grace) = if risk >= Risk::Topology {
            (300, 120)
        } else {
            (180, 90)
        };
        Self {
            hold: Duration::from_secs(hold),
            grace: Duration::from_secs(grace),
            checks,
        }
    }
}

/// Why a guarded change was undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
#[non_exhaustive]
pub enum UndoReason {
    /// The guard was told to stop.
    Stopped,
    /// Something that was good before the change was not any more.
    Harm(String),
    /// The change was not in effect any more at the end, as after a restart of the switch.
    Gone(String),
    /// The change itself failed halfway.
    ChangeFailed(String),
}

impl fmt::Display for UndoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("told to stop"),
            Self::Harm(why) | Self::Gone(why) | Self::ChangeFailed(why) => f.write_str(why),
        }
    }
}

/// The result of a guarded change.
#[derive(Debug)]
#[non_exhaustive]
pub enum Guarded {
    /// The change was made, is in effect, and did no harm that could be seen.
    Kept(Applied, WatchReport),
    /// The change had to be undone. `outcome` says whether that worked.
    Undone {
        /// Why.
        reason: UndoReason,
        /// What the settings are now.
        outcome: Aftermath,
        /// What is worse than before the change, although the settings are what they were.
        still_wrong: Vec<String>,
        /// What was seen before.
        report: WatchReport,
    },
}

/// What the switch says about the network at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Posture {
    /// Seconds since the switch started.
    uptime_s: Option<u64>,
    /// The ports for fiber, which lead to the other switch.
    fiber: BTreeSet<PortId>,
    /// The speeds of the ports that have a link.
    links: BTreeMap<PortId, Option<u64>>,
    /// Whether the switch is the root, and the port that leads to it otherwise. `None` if it cannot be told.
    root: Option<Option<PortId>>,
    /// Whether each port forwards, and its role.
    paths: BTreeMap<PortId, (Option<bool>, Option<String>)>,
    /// Google devices at each port. The Nest units are among them.
    devices: BTreeMap<PortId, BTreeSet<Mac>>,
    /// Frames with errors at each port, where the switch tells.
    errors: BTreeMap<PortId, u64>,
}

/// What may differ because of a change, and where to look for harm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Meant {
    /// Ports that are turned off.
    down: BTreeSet<PortId>,
    /// Ports whose speed changes.
    speeds: BTreeSet<PortId>,
    /// Whether the paths change.
    paths: bool,
    /// Whether spanning tree ends, so that nothing can be said about paths.
    no_tree: bool,
    /// Ports that take no part in spanning tree.
    no_path: BTreeSet<PortId>,
    /// Ports that are changed.
    ports: BTreeSet<PortId>,
    /// Whether something of the whole switch is changed.
    everywhere: bool,
}

impl Meant {
    pub(crate) fn by(steps: &[Step]) -> Self {
        let mut meant = Self::default();
        for step in steps {
            let off = step.wants("enable") == Some(&Value::Bool(false));
            match step.port {
                Some(port) => drop(meant.ports.insert(port)),
                None => meant.everywhere = true,
            }
            match (step.area, step.port) {
                (Area::Ports, Some(port)) => {
                    if off {
                        meant.down.insert(port);
                    }
                    if step.wants("linkSpeedConf").is_some() {
                        meant.speeds.insert(port);
                    }
                }
                (Area::Stp, _) => {
                    meant.paths = true;
                    meant.no_tree |= off;
                }
                (Area::Rstp, port) => {
                    meant.paths = true;
                    if off {
                        meant.no_path.extend(port);
                    }
                }
                _ => {}
            }
        }
        // Without one of its ports, spanning tree may well choose others.
        meant.paths |= !meant.down.is_empty();
        meant
    }
}

impl Posture {
    /// Whether something that gets worse at a port counts. Elsewhere, somebody may just have turned off a device.
    fn counts(&self, port: PortId, meant: &Meant) -> bool {
        !meant.down.contains(&port)
            && (meant.everywhere
                || meant.ports.contains(&port)
                || self.devices.contains_key(&port)
                || self.fiber.contains(&port)
                || self.root == Some(Some(port)))
    }

    /// What got worse, in words.
    fn worse(&self, now: &Self, meant: &Meant) -> Vec<String> {
        let mut worse = Vec::new();
        // Ports that had no link can only get better.
        let ports = || {
            self.links
                .iter()
                .filter(|(port, _)| self.counts(**port, meant))
        };
        for (port, before) in ports() {
            match (now.links.get(port), before) {
                (None, _) => worse.push(format!("port {port} has no link")),
                (Some(Some(speed)), Some(before))
                    if speed < before && !meant.speeds.contains(port) =>
                {
                    worse.push(format!("port {port} went from {before} to {speed} Mbps"));
                }
                _ => {}
            }
        }
        for (port, before) in &self.devices {
            // Some devices roam. That all of them do is a cable that is not used any more.
            let here = |now: &BTreeSet<Mac>| !now.is_disjoint(before);
            if !meant.down.contains(port) && !now.devices.get(port).is_some_and(here) {
                worse.push(format!(
                    "none of the Google devices that were at port {port} are there"
                ));
            }
        }
        for (port, _) in
            ports().filter(|(port, _)| !meant.no_tree && !meant.no_path.contains(*port))
        {
            let Some((Some(true), role)) = self.paths.get(port) else {
                continue;
            };
            let (forwards, now_role) = now.paths.get(port).cloned().unwrap_or_default();
            if forwards != Some(true) {
                worse.push(format!("port {port} does not forward"));
            } else if !meant.paths && role.is_some() && now_role.is_some() && *role != now_role {
                worse.push(format!(
                    "port {port} changed its spanning tree role to {}",
                    now_role.as_deref().unwrap_or("unknown")
                ));
            }
        }
        if !meant.paths && self.root.is_some() && self.root != now.root {
            worse.push(match now.root {
                Some(Some(port)) => format!("the root of spanning tree is now at port {port}"),
                Some(None) => "this switch became the root of spanning tree".to_owned(),
                None => "there is no root of spanning tree".to_owned(),
            });
        }
        worse
    }

    /// Whether the switch restarted since this posture, `seconds` ago. `None` if it does not tell its uptime.
    fn restarted(&self, now: &Self, seconds: f64) -> Option<bool> {
        let (before, now) = (self.uptime_s? as f64, now.uptime_s? as f64);
        Some(now < before || now + UPTIME_TOLERANCE < before + seconds)
    }
}

/// Frames with errors at the ports that count, since the change.
#[derive(Debug, Default)]
struct Errors {
    last: BTreeMap<PortId, u64>,
    /// New ones, and at how many looks there were some.
    new: BTreeMap<PortId, (u64, u32)>,
}

impl Errors {
    /// Counts from a posture before the change on, but for the ports whose links the change resets. These have a few.
    fn since(before: &Posture, steps: &[Step]) -> Self {
        let reset: Vec<_> = steps.iter().filter_map(Step::reset_port).collect();
        let mut last = before.errors.clone();
        last.retain(|port, _| !reset.contains(port));
        Self {
            last,
            ..Self::default()
        }
    }

    /// Takes another posture into account, `seconds` after the change. Returns harm.
    fn look(
        &mut self,
        before: &Posture,
        now: &Posture,
        meant: &Meant,
        seconds: f64,
    ) -> Option<String> {
        let mut harm = None;
        for (port, errors) in &now.errors {
            let last = self.last.insert(*port, *errors);
            if !before.links.contains_key(port) || !before.counts(*port, meant) {
                continue;
            }
            // Fewer errors than before mean that somebody cleared them.
            let Some(grown) = last.and_then(|last| errors.checked_sub(last)) else {
                continue;
            };
            let (new, looks) = self.new.entry(*port).or_default();
            *new = new.saturating_add(grown);
            *looks += u32::from(grown > 0);
            // A bad cable had errors before as well.
            let usual = match (before.errors.get(port), before.uptime_s) {
                (Some(errors), Some(uptime)) if uptime > 0 => {
                    *errors as f64 / uptime as f64 * seconds
                }
                _ => 0.0,
            };
            if *looks >= LOOKS_WITH_ERRORS && *new as f64 > TOO_MANY_ERRORS as f64 + 3.0 * usual {
                harm.get_or_insert(format!(
                    "port {port} had {new} frames with errors since the change"
                ));
            }
        }
        harm
    }
}

/// What a guard compares with.
#[derive(Debug)]
pub(crate) struct Watch {
    before: Posture,
    /// When that was.
    since: Instant,
    checks: Vec<ConnectionCheck>,
    grace: Duration,
}

/// What a guard sees at one moment.
#[derive(Debug, Default)]
struct Look {
    /// Connections that do not work.
    broken: Vec<String>,
    /// What the switch says that is worse than before.
    worse: Vec<String>,
    posture: Option<Posture>,
    /// Whether the switch restarted.
    restarted: bool,
}

impl Look {
    fn wrong(&self) -> Vec<String> {
        self.broken.iter().chain(&self.worse).cloned().collect()
    }
}

impl Switch {
    /// Reads what a guard compares.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn posture(&mut self) -> Result<Posture> {
        let system = self.system().await?;
        let ports = self.ports().await?;
        let tree = match self.stp_ports().await {
            // Spanning tree is off.
            Err(Error::Unavailable { .. }) => Vec::new(),
            other => other?,
        };
        let macs = self.mac_table().await?;
        let counters = self.counters().await?;
        let mut devices: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for entry in macs {
            if let (Some(port), Some(mac)) = (entry.port, entry.mac)
                && mac.is_google()
            {
                devices.entry(port).or_default().insert(mac);
            }
        }
        Ok(Posture {
            uptime_s: system.uptime_s,
            fiber: system.fiber_ports().into_iter().collect(),
            links: ports
                .iter()
                .filter(|port| port.up == Some(true))
                .map(|port| (port.port, port.mbps))
                .collect(),
            root: root_of(&tree),
            paths: tree
                .iter()
                .map(|port| (port.port, (port.is_forwarding(), port.role.clone())))
                .collect(),
            devices,
            errors: counters
                .iter()
                .filter_map(|counters| Some((counters.port, counters.errors()?)))
                .collect(),
        })
    }

    /// Makes the changes of a plan like [`Switch::apply`], and undoes them if they do harm.
    ///
    /// The network is also looked at after each step, so that a first step that does harm is the last one.
    ///
    /// `stop` ends the watch early, and undoes the changes. While they are undone, it has no effect. Nobody else
    /// can change the switch or save to its flash with this tool in the meantime.
    ///
    /// `progress` is told what is going on. It must not panic, as nothing would be undone then. Mind that
    /// `eprintln!` panics once the terminal is gone.
    ///
    /// # Errors
    ///
    /// When the changes cannot be made, and nothing was changed. Harm, and a change that failed halfway, are not
    /// errors, but [`Guarded::Undone`].
    pub async fn apply_guarded(
        &mut self,
        plan: &Plan,
        guard: &Guard,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(&str),
    ) -> Result<Guarded> {
        let mut stop = Stop::new(stop);
        let mut report = WatchReport::default();
        let prepare = async {
            let lock = self.begin_writing().await?;
            let (checks, broken) = working(&guard.checks).await;
            for check in broken {
                progress(&format!(
                    "{} does not work, so it is not watched",
                    check.name
                ));
            }
            self.check_plan(plan).await?;
            let watch = Watch {
                before: self.posture().await?,
                since: Instant::now(),
                checks,
                grace: guard.grace,
            };
            Ok((lock, watch))
        };
        let prepared: Result<_> = tokio::select! {
            biased;
            () = stop.wait() => {
                return Ok(Guarded::Undone {
                    reason: UndoReason::Stopped,
                    outcome: Aftermath::Unchanged,
                    still_wrong: Vec::new(),
                    report,
                });
            }
            prepared = prepare => prepared,
        };
        let (_lock, watch) = prepared?;
        report.watched = watch
            .checks
            .iter()
            .map(|check| check.name.clone())
            .chain([format!("the ports of {}", self.key())])
            .collect();
        if watch.before.errors.is_empty() {
            progress("the switch does not tell frames with errors, so these are not watched");
        }
        let guarded = self
            .make_and_watch(plan, guard, &watch, report, &mut stop, &mut progress)
            .await;
        let good = match &guarded {
            Ok(Guarded::Kept(..)) => true,
            Ok(Guarded::Undone { outcome, .. }) => outcome.is_good(),
            Err(_) => false,
        };
        self.end_journal(plan, good && guarded.is_ok(), &mut progress);
        guarded
    }

    async fn make_and_watch(
        &mut self,
        plan: &Plan,
        guard: &Guard,
        watch: &Watch,
        mut report: WatchReport,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Guarded> {
        let reason = match self.make(plan, stop, progress, Some(watch)).await {
            Ok(applied) if plan.is_empty() => return Ok(Guarded::Kept(applied, report)),
            Ok(applied) => {
                progress(&format!(
                    "changed; watching {} for {} s. It is not saved to flash, so a power cycle of the switch also \
                     undoes it, unless somebody changes something on its web page",
                    report.watched.join(", "),
                    guard.hold.as_secs()
                ));
                let seen = self.watch(plan, watch, guard, &mut report, progress);
                let reason = tokio::select! {
                    biased;
                    () = stop.wait() => Some(UndoReason::Stopped),
                    reason = seen => reason,
                };
                match reason {
                    Some(reason) => reason,
                    None => return Ok(Guarded::Kept(applied, report)),
                }
            }
            Err(error) => {
                let reason = match &error {
                    Error::Stopped { .. } => UndoReason::Stopped,
                    Error::Harm { what, .. } => UndoReason::Harm(what.clone()),
                    error => UndoReason::ChangeFailed(error.reason()),
                };
                match error.aftermath().cloned() {
                    Some(outcome @ Aftermath::RolledBack { .. }) => {
                        let still_wrong = self.still_wrong(watch, progress).await;
                        return Ok(Guarded::Undone {
                            reason,
                            outcome,
                            still_wrong,
                            report,
                        });
                    }
                    Some(Aftermath::Unchanged) if reason == UndoReason::Stopped => {
                        return Ok(Guarded::Undone {
                            reason,
                            outcome: Aftermath::Unchanged,
                            still_wrong: Vec::new(),
                            report,
                        });
                    }
                    Some(Aftermath::Unchanged) | None => return Err(error),
                    Some(_) => reason,
                }
            }
        };
        progress(&format!("undoing the change: {reason}"));
        let outcome = self.undo(plan, progress).await;
        let still_wrong = self.still_wrong(watch, progress).await;
        Ok(Guarded::Undone {
            reason,
            outcome,
            still_wrong,
            report,
        })
    }

    /// Compares the network with what it was before the change.
    async fn look(&mut self, watch: &Watch, meant: &Meant) -> Look {
        let mut look = Look {
            broken: broken(&watch.checks)
                .await
                .iter()
                .map(|name| format!("{name} does not work"))
                .collect(),
            ..Look::default()
        };
        // This also keeps the session alive, so that undoing does not need a login.
        match self.posture().await {
            Ok(now) => {
                let seconds = watch.since.elapsed().as_secs_f64();
                look.restarted = watch.before.restarted(&now, seconds) == Some(true);
                look.worse = watch.before.worse(&now, meant);
                look.posture = Some(now);
            }
            Err(error) => look.worse.push(error.chain()),
        }
        look
    }

    /// Looks at the network after a part of a plan was made, until it is good enough for the next part.
    pub(crate) async fn look_between(
        &mut self,
        watch: &Watch,
        made: &[Step],
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<()> {
        let meant = Meant::by(made);
        // Addresses are remembered for minutes, and links that were just reset can be lost again.
        let needed = match made.last().and_then(Step::reset_port) {
            Some(_) => 2,
            None => 1,
        };
        let start = Instant::now();
        let (mut good, mut bad) = (0, 0);
        let mut last_said = Vec::new();
        loop {
            let look = self.look(watch, &meant).await;
            let wrong = look.wrong();
            if look.restarted {
                return Err(Error::Harm {
                    what: "the switch restarted".to_owned(),
                    outcome: Aftermath::Unchanged,
                });
            }
            if wrong.is_empty() {
                good += 1;
                if good >= needed {
                    return Ok(());
                }
            } else {
                good = 0;
                bad += 1;
                if wrong != last_said {
                    progress(&wrong.join("; "));
                }
                if start.elapsed() >= watch.grace && bad >= BAD_LOOKS {
                    return Err(Error::Harm {
                        what: format!(
                            "{} for {} s, so nothing else was changed",
                            wrong.join("; "),
                            start.elapsed().as_secs()
                        ),
                        outcome: Aftermath::Unchanged,
                    });
                }
            }
            last_said = wrong;
            if stop.during(self.timing().guard_poll).await {
                return Err(Error::Stopped {
                    outcome: Aftermath::Unchanged,
                });
            }
        }
    }

    /// Watches the network. Returns why the change has to be undone, or `None`.
    async fn watch(
        &mut self,
        plan: &Plan,
        watch: &Watch,
        guard: &Guard,
        report: &mut WatchReport,
        progress: &mut dyn FnMut(&str),
    ) -> Option<UndoReason> {
        let meant = Meant::by(&plan.steps);
        let settle = self.timing().guard_settle;
        // Whatever comes and goes for that long is not going to get better.
        let patience = guard.hold + guard.grace + settle * 2;
        let mut errors = Errors::since(&watch.before, &plan.steps);
        let start = Instant::now();
        let mut last_good = start;
        let mut good_since = None;
        let mut was_good = false;
        let mut bad_looks = 0;
        let mut counted = false;
        let mut relapses = 0;
        let mut last_said = Vec::new();
        loop {
            let look = self.look(watch, &meant).await;
            report.rounds += 1;
            if look.restarted {
                return Some(UndoReason::Gone(
                    "the switch restarted, and what was not saved is lost then".to_owned(),
                ));
            }
            if let Some(now) = &look.posture {
                let seconds = watch.since.elapsed().as_secs_f64();
                if let Some(harm) = errors.look(&watch.before, now, &meant, seconds) {
                    report.failed_rounds += 1;
                    return Some(UndoReason::Harm(harm));
                }
            }
            let wrong = look.wrong();
            if wrong.is_empty() {
                if !last_said.is_empty() {
                    progress("everything is good again");
                }
                (bad_looks, counted, was_good) = (0, false, true);
                last_good = Instant::now();
                let since: Instant = *good_since.get_or_insert(last_good);
                if start.elapsed() >= guard.hold && since.elapsed() >= settle {
                    break;
                }
            } else {
                report.failed_rounds += 1;
                good_since = None;
                bad_looks += 1;
                // A connection can fail once on a good day. What the switch says is certain.
                if was_good && !counted && (bad_looks > 1 || !look.worse.is_empty()) {
                    counted = true;
                    relapses += 1;
                }
                if wrong != last_said {
                    progress(&wrong.join("; "));
                }
                let wrong = wrong.join("; ");
                if last_good.elapsed() >= guard.grace && bad_looks >= BAD_LOOKS {
                    return Some(UndoReason::Harm(format!(
                        "{wrong} for {} s",
                        last_good.elapsed().as_secs()
                    )));
                }
                if relapses > MOST_RELAPSES {
                    return Some(UndoReason::Harm(format!(
                        "{wrong}, and it comes and goes ({} of {} looks were bad)",
                        report.failed_rounds, report.rounds
                    )));
                }
                if start.elapsed() >= patience && bad_looks >= BAD_LOOKS {
                    return Some(UndoReason::Harm(format!(
                        "{wrong}, and it does not settle ({} of {} looks were bad)",
                        report.failed_rounds, report.rounds
                    )));
                }
            }
            last_said = wrong;
            sleep(self.timing().guard_poll).await;
        }
        // Somebody else may have changed it back.
        match self.not_in_effect(plan).await {
            Ok(gone) if gone.is_empty() => None,
            Ok(gone) => Some(UndoReason::Gone(format!(
                "the change is not in effect any more: {}",
                list(&gone)
            ))),
            Err(error) => Some(UndoReason::Harm(error.chain())),
        }
    }

    /// What stays worse than before a change that was undone.
    async fn still_wrong(&mut self, watch: &Watch, progress: &mut dyn FnMut(&str)) -> Vec<String> {
        // Nothing is meant to be different any more, and what may be the reason is everywhere.
        let meant = Meant {
            everywhere: true,
            ..Meant::default()
        };
        let start = Instant::now();
        let mut looks = 0;
        let mut last_said = Vec::new();
        loop {
            let wrong = self.look(watch, &meant).await.wrong();
            looks += 1;
            if wrong.is_empty() || start.elapsed() >= watch.grace && looks >= BAD_LOOKS {
                return wrong;
            }
            if wrong != last_said {
                progress(&format!("after undoing: {}", wrong.join("; ")));
            }
            last_said = wrong;
            sleep(self.timing().guard_poll).await;
        }
    }

    /// Puts old settings back, for as long as it takes.
    async fn undo(&mut self, plan: &Plan, progress: &mut dyn FnMut(&str)) -> Aftermath {
        let deadline = Instant::now() + self.timing().undo_limit;
        let mut refusals = 0;
        loop {
            let outcome = self.recover(plan, progress).await;
            match outcome {
                Aftermath::Unchanged | Aftermath::RolledBack { .. } => {
                    self.remember_aftermath(plan, &outcome, progress);
                    return outcome;
                }
                // Some changes cannot be undone, but the switch may also just be busy.
                Aftermath::LeftChanged(_) => refusals += 1,
                Aftermath::Unknown(_) => {}
            }
            if refusals >= UNDO_REFUSALS || Instant::now() >= deadline {
                self.remember_aftermath(plan, &outcome, progress);
                return outcome;
            }
            progress(&format!("cannot undo it yet: {outcome}"));
            sleep(self.timing().undo_poll).await;
        }
    }
}

/// The names of the checks that fail. Checks all at once, as one that fails takes seconds.
async fn broken(checks: &[ConnectionCheck]) -> Vec<String> {
    let mut tasks = JoinSet::new();
    for (index, check) in checks.iter().cloned().enumerate() {
        tasks.spawn(async move { (index, check.name.clone(), check.works().await) });
    }
    let mut broken = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Ok((index, name, false)) = result {
            broken.push((index, name));
        }
    }
    broken.sort();
    broken.into_iter().map(|(_, name)| name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(number: u8) -> PortId {
        PortId::Physical(number)
    }

    fn nest(number: u8) -> Mac {
        Mac::new([0xb8, 0x7b, 0xd4, 0, 0, number])
    }

    fn posture() -> Posture {
        let path = |role: &str| (Some(true), Some(role.to_owned()));
        Posture {
            uptime_s: Some(100_000),
            fiber: [port(9), port(10)].into(),
            // Port 5 has some device that nobody cares about.
            links: [
                (port(1), Some(1000)),
                (port(5), Some(1000)),
                (port(9), Some(10_000)),
            ]
            .into(),
            root: Some(None),
            paths: [
                (port(1), path("Designated")),
                (port(2), (Some(false), Some("Disabled".to_owned()))),
                (port(5), path("Designated")),
                (port(9), path("Designated")),
            ]
            .into(),
            devices: [(port(1), [nest(1), nest(2)].into())].into(),
            errors: [(port(1), 5)].into(),
        }
    }

    fn everywhere() -> Meant {
        Meant {
            everywhere: true,
            ..Meant::default()
        }
    }

    fn at(number: u8) -> Meant {
        Meant {
            ports: [port(number)].into(),
            ..Meant::default()
        }
    }

    fn lose(now: &mut Posture, number: u8) {
        now.links.remove(&port(number));
    }

    fn speed(now: &mut Posture, number: u8, mbps: Option<u64>) {
        now.links.insert(port(number), mbps);
    }

    fn path(now: &mut Posture, number: u8, forwards: bool, role: &str) {
        now.paths
            .insert(port(number), (Some(forwards), Some(role.to_owned())));
    }

    fn worse(change: impl FnOnce(&mut Posture), meant: &Meant) -> Vec<String> {
        let mut now = posture();
        change(&mut now);
        posture().worse(&now, meant)
    }

    #[test]
    fn what_stays_the_same_is_not_worse() {
        for meant in [everywhere(), at(1)] {
            assert!(worse(|_| {}, &meant).is_empty());
            // Somebody turns on a device, another one gets a faster link, and a guest comes.
            let better = worse(
                |now| {
                    speed(now, 2, Some(2500));
                    path(now, 2, true, "Designated");
                    speed(now, 5, Some(2500));
                    now.devices.insert(port(2), [nest(3)].into());
                    now.devices.insert(port(1), [nest(2)].into());
                },
                &meant,
            );
            assert!(better.is_empty(), "{better:?}");
            let unknown = worse(|now| speed(now, 5, None), &meant);
            assert!(unknown.is_empty(), "{unknown:?}");
        }
        // A speed that was not known cannot get worse.
        let mut before = posture();
        before.links.insert(port(1), None);
        assert!(before.worse(&posture(), &everywhere()).is_empty());
        // Nor can a path that was blocked.
        let mut before = posture();
        path(&mut before, 1, false, "Alternate");
        assert!(before.worse(&posture(), &everywhere()).is_empty());
    }

    #[test]
    fn what_gets_worse_is_named() {
        let meant = everywhere();
        let links = worse(|now| lose(now, 1), &meant);
        assert_eq!(links, ["port 1 has no link"]);
        let speeds = worse(|now| speed(now, 1, Some(100)), &meant);
        assert_eq!(speeds, ["port 1 went from 1000 to 100 Mbps"]);
        // The unit went on over WiFi, and is seen through another one.
        let moved = worse(
            |now| {
                let devices = now.devices.remove(&port(1)).unwrap();
                now.devices.insert(port(2), devices);
            },
            &meant,
        );
        assert_eq!(
            moved,
            ["none of the Google devices that were at port 1 are there"]
        );
        let blocked = worse(|now| path(now, 1, false, "Alternate"), &meant);
        assert_eq!(blocked, ["port 1 does not forward"]);
        let root = worse(
            |now| {
                now.root = Some(Some(port(1)));
                path(now, 1, true, "Root");
            },
            &meant,
        );
        assert_eq!(root.len(), 2, "{root:?}");
        assert!(root[0].contains("role to Root"), "{root:?}");
    }

    /// Somebody turns a device off during the watch, at a port that the change has nothing to do with.
    #[test]
    fn what_cannot_be_because_of_the_change_does_not_count() {
        let off = |now: &mut Posture| {
            now.links.remove(&port(5));
            now.paths.remove(&port(5));
        };
        assert!(worse(off, &at(1)).is_empty());
        assert_eq!(worse(off, &at(5)).len(), 2);
        // A change of the whole switch can be the reason.
        assert_eq!(worse(off, &everywhere()).len(), 2);
        // Where Nest units and the other switch are, it counts in any case.
        for number in [1, 9] {
            let links = worse(|now| lose(now, number), &at(2));
            assert_eq!(links.len(), 1, "{number}: {links:?}");
        }
    }

    #[test]
    fn what_is_meant_is_not_worse() {
        let gone = Meant {
            down: [port(1)].into(),
            paths: true,
            ..at(1)
        };
        let off = worse(
            |now| {
                now.links.remove(&port(1));
                now.paths.remove(&port(1));
                now.devices.clear();
                now.root = Some(Some(port(9)));
            },
            &gone,
        );
        assert!(off.is_empty(), "{off:?}");
        let slower = Meant {
            speeds: [port(1)].into(),
            ..at(1)
        };
        assert!(worse(|now| speed(now, 1, Some(100)), &slower).is_empty());
        assert_eq!(worse(|now| now.links.clear(), &slower).len(), 2);
        // Paths may change, but not stop.
        let paths = Meant {
            paths: true,
            ..everywhere()
        };
        let change = |now: &mut Posture| {
            now.root = Some(Some(port(9)));
            path(now, 9, true, "Root");
        };
        assert!(worse(change, &paths).is_empty());
        let stop = |now: &mut Posture| drop(now.paths.insert(port(9), (Some(false), None)));
        assert_eq!(worse(stop, &paths), ["port 9 does not forward"]);
    }

    /// Without spanning tree, the switch says nothing about paths.
    #[test]
    fn turning_spanning_tree_off_is_not_harm_by_itself() {
        let off = |now: &mut Posture| {
            now.paths.clear();
            now.root = None;
        };
        let step = |area, port| Step {
            area,
            port,
            diffs: vec![crate::settings::Diff {
                area,
                key: crate::settings::Key::new(port, "enable"),
                before: Some(true.into()),
                after: Some(false.into()),
            }],
            risk: Risk::Dangerous,
        };
        let meant = Meant::by(&[step(Area::Stp, None)]);
        assert!(worse(off, &meant).is_empty());
        // Everything else still counts.
        assert_eq!(worse(|now| now.links.clear(), &meant).len(), 3);
        let one = Meant::by(&[step(Area::Rstp, Some(port(1)))]);
        assert!(worse(|now| path(now, 1, false, "Disabled"), &one).is_empty());
        assert_eq!(
            worse(|now| path(now, 9, false, "Disabled"), &one),
            ["port 9 does not forward"]
        );
    }

    #[test]
    fn restarts_are_noticed() {
        let at = |uptime| Posture {
            uptime_s: uptime,
            ..Posture::default()
        };
        let before = at(Some(1000));
        for (uptime, seconds, restarted) in [
            (Some(1100), 100.0, Some(false)),
            (Some(1090), 100.0, Some(false)),
            (Some(5), 100.0, Some(true)),
            // It was not up for long before, either.
            (Some(1010), 1000.0, Some(true)),
            // The clock was set, and the uptime went along by 26 years.
            (Some(848_316_300), 100.0, Some(false)),
            (None, 100.0, None),
        ] {
            assert_eq!(
                before.restarted(&at(uptime), seconds),
                restarted,
                "{uptime:?}"
            );
        }
        assert_eq!(at(None).restarted(&before, 1.0), None);
        // A restart after that is one.
        assert_eq!(at(Some(848_316_300)).restarted(&before, 100.0), Some(true));
    }

    fn look_for_errors(readings: &[u64], meant: &Meant, uptime_s: Option<u64>) -> Option<String> {
        let with = |errors: u64| Posture {
            uptime_s,
            errors: [(port(1), errors)].into(),
            ..posture()
        };
        let before = with(5);
        let mut errors = Errors::since(&before, &[]);
        let looks = readings.iter().enumerate();
        looks.fold(None, |harm, (index, reading)| {
            let seconds = (index + 1) as f64 * 10.0;
            harm.or(errors.look(&before, &with(*reading), meant, seconds))
        })
    }

    #[test]
    fn errors_that_go_on_are_harm() {
        let harm = |readings: &[u64]| look_for_errors(readings, &at(1), Some(100_000));
        assert_eq!(harm(&[5, 5, 5]), None);
        // Few, or a burst that is over.
        assert_eq!(harm(&[8, 10, 12, 15, 15]), None);
        assert_eq!(harm(&[500, 500, 500, 500]), None);
        // Somebody cleared them.
        assert_eq!(harm(&[0, 0, 0]), None);
        let steady = harm(&[15, 25, 35]).unwrap();
        assert_eq!(steady, "port 1 had 30 frames with errors since the change");
        // Slow, and with good looks in between.
        assert!(harm(&[9, 9, 13, 13, 17, 17]).is_some());
        assert!(harm(&[100, 0, 100, 0, 100, 0, 100, 0, 5, 10, 15]).is_some());
    }

    #[test]
    fn errors_only_count_where_they_can_be_because_of_the_change() {
        let readings = [105, 205, 305, 405];
        // There are Nest units at the port.
        assert!(look_for_errors(&readings, &at(2), Some(100_000)).is_some());
        let off = Meant {
            down: [port(1)].into(),
            ..at(1)
        };
        assert_eq!(look_for_errors(&readings, &off, Some(100_000)), None);
        // A cable that always was as bad: 5 errors in 10 seconds are usual.
        assert_eq!(
            look_for_errors(&[10, 15, 20, 25, 30], &at(1), Some(10)),
            None
        );
        assert!(look_for_errors(&readings, &at(1), Some(10)).is_some());
        assert!(look_for_errors(&readings, &at(1), None).is_some());
    }

    #[test]
    fn errors_of_a_reset_do_not_count() {
        let reset = Step {
            area: Area::Eee,
            port: Some(port(1)),
            diffs: vec![crate::settings::Diff {
                area: Area::Eee,
                key: crate::settings::Key::new(Some(port(1)), "enable"),
                before: Some(true.into()),
                after: Some(false.into()),
            }],
            risk: Risk::LinkReset,
        };
        assert!(Errors::since(&posture(), &[reset]).last.is_empty());
        assert_eq!(Errors::since(&posture(), &[]).last.len(), 1);
    }

    #[test]
    fn links_get_less_time_than_paths() {
        let links = Guard::for_risk(Risk::LinkReset, Vec::new());
        let paths = Guard::for_risk(Risk::Topology, Vec::new());
        assert!(links.hold < paths.hold && links.grace < paths.grace);
        // Longer than a reset of a link takes.
        assert!(links.grace >= Duration::from_secs(60) && links.hold > links.grace);
    }

    #[tokio::test]
    async fn failing_checks_are_named_in_their_order() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let closed = {
            let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            other.local_addr().unwrap()
        };
        let checks: Vec<_> = [("a", closed), ("b", open), ("c", closed)]
            .map(|(name, address)| ConnectionCheck::device(name, address, None))
            .into();
        assert_eq!(broken(&checks).await, ["a", "c"]);
    }
}
