//! Judging what the switch tells.
//!
//! The rules are for this project's network: the switch is the wired backhaul of a mesh of Nest units, and
//! spanning tree has to prefer the cables to the radio. `docs/switch-analysis.md` has the reasons.
//!
//! Nothing is called good that the switch did not tell. Not all of its answers were seen on the real device, and a
//! value under another name must not look like a healthy switch.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::area::Area;
use crate::client::Switch;
use crate::error::{Error, Result};
use crate::firmware::{FirmwareMemory, WriteRecord, command_for};
use crate::flash::Unfinished;
use crate::mac::Mac;
use crate::port::PortId;
use crate::settings::AreaSettings;
use crate::status::{
    Board, Counters, Load, LoopState, MacEntry, PortStatus, Sfp, SpanningTree, StpPort, SystemInfo,
    root_of,
};
use crate::store::Unsaved;

/// The firmware version that this project's documents are about.
pub const KNOWN_FIRMWARE: &str = "v1.00.16";

/// The priority that makes the switch the root of spanning tree. The Nest units have some 31000.
const ROOT_PRIORITY: u64 = 4096;

/// A share of discarded frames that is worth a look. Short bursts always lose a few where a fast port sends to a
/// slow one.
const NOTABLE_DISCARDS: f64 = 1e-4;

/// So many spanning tree messages that were not understood are worth mentioning.
const CONFUSED: u64 = 10;

/// Degrees Celsius that are too warm for a switch without a fan.
const TOO_WARM: f64 = 70.0;

/// Percent of the time in which the CPU should have nothing to do. It only handles what the hardware cannot.
const IDLE_ENOUGH: f64 = 50.0;

/// How important a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// As it should be.
    Good,
    /// Worth knowing. Not necessarily wrong.
    Notice,
    /// Likely hurts the network.
    Problem,
}

/// Something that the switch shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// How important it is.
    pub severity: Severity,
    /// What it is about.
    pub area: &'static str,
    /// What was found, and what could be done.
    pub text: String,
}

/// What findings are based on. Parts that could not be read are `None` or empty.
#[derive(Debug, Clone, Default, Serialize)]
#[allow(missing_docs)]
pub struct Facts {
    /// What the configuration calls the switch.
    pub key: String,
    pub system: Option<SystemInfo>,
    pub load: Option<Load>,
    pub board: Option<Board>,
    pub ports: Vec<PortStatus>,
    pub counters: Vec<Counters>,
    pub tree: Option<SpanningTree>,
    pub stp: Vec<StpPort>,
    #[serde(skip)]
    pub macs: Vec<MacEntry>,
    pub loops: Vec<LoopState>,
    pub sfps: BTreeMap<PortId, Option<Sfp>>,
    /// Settings by area.
    #[serde(skip)]
    pub settings: BTreeMap<Area, AreaSettings>,
    /// Whether the switch asked for another password at the login.
    pub default_password: Option<bool>,
    /// What this tool changed and did not save.
    pub unsaved: Option<Unsaved>,
    /// What a run is changing, or was when it ended in the middle.
    pub unfinished: Option<Unfinished>,
    /// Firmware that is being written, or may be.
    pub writing: Option<WriteRecord>,
    /// Whether the run that writes it is still there.
    pub writer_is_there: bool,
    /// Why the switch must not be restarted.
    pub no_restart: Option<String>,
    /// What the switch said about a write by somebody else since the last start that this tool knows of.
    pub foreign_write: Option<String>,
    /// Whether this tool remembers what it changed.
    pub remembers: bool,
    /// The Ethernet addresses of this project's switches.
    pub switches: Vec<Mac>,
    /// What could not be read, and why.
    pub unread: Vec<String>,
}

impl Facts {
    /// What is known about a switch that could not be read at all.
    #[must_use]
    pub fn none(key: &str, error: &Error) -> Self {
        Self {
            key: key.to_owned(),
            unread: vec![error.chain()],
            ..Self::default()
        }
    }
}

/// Areas whose settings have rules.
const JUDGED: &[Area] = &[
    Area::Eee,
    Area::Loops,
    Area::Igmp,
    Area::MulticastFilter,
    Area::DhcpSnooping,
    Area::Storm,
    Area::Dos,
    Area::Qos,
    Area::Lldp,
    Area::Cli,
    Area::Web,
];

impl Switch {
    /// Reads everything that findings are based on. `switches` are the Ethernet addresses of other switches of
    /// this project, as far as they are known.
    ///
    /// # Errors
    ///
    /// When the switch cannot be reached at all. Single parts that fail are left out.
    pub async fn facts(&mut self, switches: &[Mac]) -> Result<Facts> {
        let system = self.system().await?;
        let mut unread = Vec::new();
        let mut settings = BTreeMap::new();
        for &area in JUDGED {
            let result = self.settings(area).await;
            if let Some(values) = keep(area.name(), result, &mut unread) {
                settings.insert(area, values);
            }
        }
        let mut facts = Facts {
            key: self.key().to_owned(),
            load: keep("load", self.load().await, &mut unread),
            board: keep("board", self.board().await, &mut unread),
            ports: keep("ports", self.ports().await, &mut unread).unwrap_or_default(),
            counters: keep("counters", self.counters().await, &mut unread).unwrap_or_default(),
            tree: keep("stp", self.spanning_tree().await, &mut unread),
            stp: keep("rstp", self.stp_ports().await, &mut unread).unwrap_or_default(),
            macs: keep("mac", self.mac_table().await, &mut unread).unwrap_or_default(),
            loops: keep("loops", self.loops().await, &mut unread).unwrap_or_default(),
            sfps: keep("sfp", self.sfps().await, &mut unread).unwrap_or_default(),
            settings,
            default_password: self.has_default_password(),
            unsaved: None,
            unfinished: None,
            writing: None,
            writer_is_there: false,
            no_restart: None,
            foreign_write: None,
            remembers: false,
            switches: switches.iter().copied().chain(system.mac).collect(),
            system: Some(system),
            unread: Vec::new(),
        };
        if self.store().is_some() {
            let unsaved = keep("memory", self.unsaved().await, &mut unread);
            facts.remembers = unsaved.is_some();
            facts.unsaved = unsaved.flatten();
            // A damaged memory is told once.
            if facts.remembers {
                facts.unfinished = keep("memory", self.unfinished().await, &mut unread).flatten();
                let memory = keep("memory", self.firmware_memory(None).await, &mut unread);
                let is_known = memory.is_some();
                facts.writing = memory.and_then(|memory| memory.writing);
                facts.writer_is_there =
                    facts.writing.is_some() && matches!(self.lock_writer(), Err(Error::Busy));
                if is_known && facts.writing.is_none() {
                    let refusal = self.why_not_restart().await;
                    facts.no_restart = keep("firmware", refusal, &mut unread).flatten();
                    // That may have noted something.
                    let memory = keep("memory", self.firmware_memory(None).await, &mut unread);
                    let foreign = memory
                        .as_ref()
                        .and_then(FirmwareMemory::foreign_since_start);
                    facts.foreign_write = foreign.map(|foreign| foreign.said.clone());
                }
            }
        }
        let not_stored = self.not_stored.take();
        unread.extend(not_stored.map(|why| format!("memory: {why}")));
        facts.unread = unread;
        Ok(facts)
    }
}

/// Leaves out what the switch does not have.
fn keep<T>(what: &str, result: Result<T>, unread: &mut Vec<String>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(Error::Unavailable { .. }) => None,
        Err(error) => {
            unread.push(format!("{what}: {}", error.chain()));
            None
        }
    }
}

/// Judges facts. The most important findings come first.
#[must_use]
pub fn judge(facts: &Facts) -> Vec<Finding> {
    let mut report = Report::default();
    for error in &facts.unread {
        report.add(Severity::Problem, "tool", error.clone());
    }
    judge_system(facts, &mut report);
    judge_links(facts, &mut report);
    judge_eee(facts, &mut report);
    judge_tree(facts, &mut report);
    judge_devices(facts, &mut report);
    judge_loops(facts, &mut report);
    judge_modules(facts, &mut report);
    judge_features(facts, &mut report);
    judge_counters(facts, &mut report);
    let mut findings = report.findings;
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    findings
}

#[derive(Default)]
struct Report {
    findings: Vec<Finding>,
}

impl Report {
    fn add(&mut self, severity: Severity, area: &'static str, text: String) {
        self.findings.push(Finding {
            severity,
            area,
            text,
        });
    }

    /// Adds a finding of `severity`, or one that all is well.
    fn check(
        &mut self,
        good: bool,
        severity: Severity,
        area: &'static str,
        well: impl Into<String>,
        wrong: impl Into<String>,
    ) {
        if good {
            self.add(Severity::Good, area, well.into());
        } else {
            self.add(severity, area, wrong.into());
        }
    }
}

fn list(ports: &[PortId]) -> String {
    let names: Vec<_> = ports.iter().map(ToString::to_string).collect();
    match &names[..] {
        [one] => format!("port {one}"),
        _ => format!("ports {}", names.join(",")),
    }
}

fn judge_system(facts: &Facts, report: &mut Report) {
    if let Some(system) = &facts.system {
        let firmware = system.firmware.as_deref().unwrap_or("unknown");
        report.check(
            firmware == KNOWN_FIRMWARE,
            Severity::Notice,
            "firmware",
            format!("firmware {firmware}"),
            format!(
                "firmware {firmware} is not the one that the documents are about ({KNOWN_FIRMWARE}). Answers may \
                 differ"
            ),
        );
        if let Some(uptime) = system.uptime_s {
            report.check(
                uptime >= 3600,
                Severity::Notice,
                "uptime",
                "up for more than an hour",
                format!("the switch restarted {} minutes ago", uptime / 60),
            );
        }
        if let Some(set) = system.clock_is_set() {
            report.check(
                set,
                Severity::Notice,
                "clock",
                "the clock is set",
                "the clock is not set, so the times in the log are wrong. `clock set` sets it",
            );
        }
        let default = [system.first_login, facts.default_password];
        if default.iter().any(Option::is_some) {
            report.check(
                !default.contains(&Some(true)),
                Severity::Problem,
                "password",
                "the password is not the default",
                "the password is still the one of a new switch. `password change` changes it",
            );
        }
        let sensor = facts.board.as_ref().and_then(Board::has_sensor) == Some(true);
        if let Some(celsius) = system.celsius.filter(|_| sensor) {
            report.check(
                celsius < TOO_WARM,
                Severity::Notice,
                "temperature",
                format!("{celsius:.0} °C"),
                format!("{celsius:.0} °C is warm for a switch without a fan. Give it room"),
            );
        }
    }
    if let Some(idle) = facts.load.as_ref().and_then(|load| load.cpu_idle_percent) {
        report.check(
            idle >= IDLE_ENOUGH,
            Severity::Notice,
            "CPU",
            format!("the CPU is idle for {idle:.0}% of the time"),
            format!(
                "the CPU is only idle for {idle:.0}% of the time. Turn off what inspects packets"
            ),
        );
    }
    if let Some(writing) = &facts.writing {
        let (severity, text) = if facts.writer_is_there {
            (
                Severity::Notice,
                format!(
                    "another run writes firmware to partition {}",
                    writing.partition
                ),
            )
        } else {
            (
                Severity::Problem,
                format!(
                    "firmware may be being written to partition {}, and nobody sees the end. Do not restart the \
                     switch, and do not pull its plug. {} waits for the end",
                    writing.partition,
                    command_for(&facts.key, "firmware watch")
                ),
            )
        };
        report.add(severity, "firmware", text);
    }
    if let Some(why) = &facts.no_restart {
        let text = format!(
            "do not restart the switch, and do not pull its plug: {why}. See {}",
            command_for(&facts.key, "firmware status")
        );
        report.add(Severity::Problem, "firmware", text);
    }
    if let Some(said) = &facts.foreign_write {
        let text = format!(
            "somebody else wrote firmware since the last start that this tool knows of ({said}), so it is not known what the \
             next one is from. See {}",
            command_for(&facts.key, "firmware status")
        );
        report.add(Severity::Notice, "firmware", text);
    }
    if let Some(unfinished) = &facts.unfinished {
        let count = unfinished.changes.len();
        if unfinished.running {
            report.add(
                Severity::Notice,
                "changes",
                format!("another run is changing {count} settings, or guards them"),
            );
        } else {
            report.add(
                Severity::Problem,
                "changes",
                format!(
                    "an earlier run ended in the middle of {count} changes. {} lists them, and {} puts the old values back",
                    command_for(&facts.key, "unfinished show"),
                    command_for(&facts.key, "unfinished undo --yes")
                ),
            );
        }
    }
    match &facts.unsaved {
        None if !facts.remembers => {}
        Some(unsaved) => report.add(
            Severity::Notice,
            "flash",
            format!(
                "{} changes are not saved to flash, as far as this tool knows, and are lost with a power \
                 cycle. `flash status` lists them",
                unsaved.len()
            ),
        ),
        None => report.add(
            Severity::Good,
            "flash",
            "this tool changed nothing that is not saved".to_owned(),
        ),
    }
}

fn judge_links(facts: &Facts, report: &mut Report) {
    let is_fiber = |port: PortId| {
        facts
            .system
            .as_ref()
            .and_then(|system| system.is_fiber(port))
            == Some(true)
    };
    let mut good = 0;
    for port in &facts.ports {
        let name = format!("port {}", port.port);
        let seen = facts.macs.iter().any(|entry| entry.port == Some(port.port));
        if port.up == Some(false) && seen {
            report.add(
                Severity::Problem,
                "link",
                format!("{name} has no link, although devices were seen there a moment ago"),
            );
        }
        let forced = port
            .configured_speed
            .as_deref()
            .is_some_and(|speed| !speed.eq_ignore_ascii_case("auto"));
        if forced {
            report.add(
                Severity::Notice,
                "link",
                format!(
                    "{name} has a forced speed. `set ports.{} linkSpeedConf=Auto`",
                    port.port
                ),
            );
        }
        // A trunk without ports can say that it is turned off.
        if port.enabled == Some(false) && !matches!(port.port, PortId::Trunk(_)) {
            report.add(Severity::Notice, "link", format!("{name} is turned off"));
        }
        if port.up != Some(true) {
            continue;
        }
        let Some(mbps) = port.mbps else {
            report.add(
                Severity::Notice,
                "link",
                format!("{name} has a link of a speed that this tool does not know"),
            );
            continue;
        };
        let expected = if is_fiber(port.port) { 10_000 } else { 1000 };
        if mbps < expected || port.full_duplex == Some(false) {
            report.add(
                Severity::Notice,
                "link",
                format!(
                    "{name} has a link of {}. A cable or a module may be bad",
                    port.link_text()
                ),
            );
        } else {
            good += 1;
        }
    }
    if good > 0 {
        report.add(
            Severity::Good,
            "link",
            format!("{good} links have the speed that is expected"),
        );
    }
}

fn judge_eee(facts: &Facts, report: &mut Report) {
    let Some(eee) = facts.settings.get(&Area::Eee) else {
        return;
    };
    let ports = |state: Option<bool>| -> Vec<PortId> {
        eee.ports()
            .into_iter()
            .filter(|port| eee.is_on(Some(*port), "enable") == state)
            .collect()
    };
    let (on, off, unknown) = (ports(Some(true)), ports(Some(false)), ports(None));
    if !on.is_empty() {
        report.add(
            Severity::Problem,
            "EEE",
            format!(
                "Energy Efficient Ethernet is on at {}. It caused packet loss. `eee off PORTS` turns it off",
                list(&on)
            ),
        );
    }
    if !unknown.is_empty() || eee.ports().is_empty() {
        report.add(
            Severity::Notice,
            "EEE",
            "the switch does not tell for all ports whether Energy Efficient Ethernet is on"
                .to_owned(),
        );
    } else if on.is_empty() && !off.is_empty() {
        report.add(
            Severity::Good,
            "EEE",
            "Energy Efficient Ethernet is off everywhere".to_owned(),
        );
    }
}

fn judge_tree(facts: &Facts, report: &mut Report) {
    let Some(tree) = &facts.tree else {
        return;
    };
    if tree.enabled == Some(false) {
        report.add(
            Severity::Problem,
            "STP",
            "spanning tree is off. The mesh is a loop, and Nest units find their backhaul with spanning tree. \
             `set stp enable=on`"
                .to_owned(),
        );
        return;
    }
    match (tree.enabled, tree.protocol.as_deref()) {
        (Some(_), Some(protocol)) => report.check(
            protocol.eq_ignore_ascii_case("rstp"),
            Severity::Problem,
            "STP",
            "spanning tree is on, in RSTP mode",
            format!("the spanning tree mode is {protocol}. `set stp protocol=rstp`"),
        ),
        _ => report.add(
            Severity::Notice,
            "STP",
            "it cannot be told whether spanning tree is on, or in which mode".to_owned(),
        ),
    }
    match root_of(&facts.stp) {
        Some(None) => {
            report.add(Severity::Good, "STP", "this switch is the root".to_owned());
            if let Some(priority) = tree.priority {
                report.check(
                    priority == ROOT_PRIORITY,
                    Severity::Notice,
                    "STP",
                    format!("the priority is {priority}"),
                    format!(
                        "the priority is {priority}, and {ROOT_PRIORITY} is what keeps this switch the root. \
                         `set stp priority={ROOT_PRIORITY}`"
                    ),
                );
            }
        }
        Some(Some(port)) => judge_other_root(facts, tree, port, report),
        None => report.add(
            Severity::Notice,
            "STP",
            "it cannot be told whether this switch is the root".to_owned(),
        ),
    }
    let blocked: Vec<_> = facts
        .stp
        .iter()
        .filter(|port| port.is_blocked())
        .map(|port| port.port)
        .collect();
    if !blocked.is_empty() {
        report.add(
            Severity::Problem,
            "STP",
            format!(
                "spanning tree blocks {}. If a Nest unit is there, it uses its radio instead of the cable",
                list(&blocked)
            ),
        );
    } else if !facts.stp.is_empty() && facts.stp.iter().all(|port| port.role.is_some()) {
        report.add(Severity::Good, "STP", "no port is blocked".to_owned());
    }
    let confused: Vec<_> = tree
        .bpdus
        .iter()
        // One in months was seen on a switch with nothing wrong.
        .filter(|bpdus| bpdus.invalid.is_some_and(|invalid| invalid >= CONFUSED))
        .map(|bpdus| bpdus.port)
        .collect();
    if !confused.is_empty() {
        report.add(
            Severity::Notice,
            "STP",
            format!(
                "{} received spanning tree messages that were not understood",
                list(&confused)
            ),
        );
    }
}

/// Another bridge is the root. It has to be the other switch, and the path to it has to be the fiber.
fn judge_other_root(facts: &Facts, tree: &SpanningTree, port: PortId, report: &mut Report) {
    let Some(root) = tree.root.mac else {
        report.add(
            Severity::Notice,
            "STP",
            format!("the root is at port {port}, and it cannot be told what it is"),
        );
        return;
    };
    let is_ours = facts.switches.contains(&root);
    let vendor = root.vendor().unwrap_or("unknown");
    // The address that a switch uses for spanning tree may not be the one that it calls its own.
    let is_switch = is_ours || vendor.to_lowercase().contains("trendnet");
    report.check(
        is_switch,
        Severity::Problem,
        "STP",
        "the other switch is the root",
        format!(
            "the root is neither of the switches (its vendor is {vendor}), and is at port {port}. Nest units then \
             use their radio instead of the cables. `set stp priority={ROOT_PRIORITY}` on the first switch"
        ),
    );
    let fiber = facts
        .system
        .as_ref()
        .and_then(|system| system.is_fiber(port));
    if let Some(fiber) = fiber {
        report.check(
            fiber,
            Severity::Notice,
            "STP",
            format!("the path to the root is port {port}"),
            format!("the path to the root is port {port}, and not an SFP+ port, as for the cable between the switches"),
        );
    }
}

/// Ports at which Nest units are, or other Google devices.
fn judge_devices(facts: &Facts, report: &mut Report) {
    let uplink = root_of(&facts.stp).flatten();
    let mut google: BTreeSet<PortId> = BTreeSet::new();
    let mut places: BTreeMap<Mac, BTreeSet<PortId>> = BTreeMap::new();
    for entry in &facts.macs {
        let (Some(port), Some(mac)) = (entry.port, entry.mac) else {
            continue;
        };
        places.entry(mac).or_default().insert(port);
        let is_fiber = facts
            .system
            .as_ref()
            .and_then(|system| system.is_fiber(port))
            == Some(true);
        // What is behind the other switch is the other switch's business.
        if mac.is_google() && Some(port) != uplink && !is_fiber {
            google.insert(port);
        }
    }
    let twice: Vec<_> = places.iter().filter(|(_, ports)| ports.len() > 1).collect();
    if !places.is_empty() {
        report.check(
            twice.is_empty(),
            Severity::Problem,
            "MAC table",
            "no address is at two ports",
            format!(
                "{} addresses are at two ports at once, which may be a loop. `mac-table` lists them",
                twice.len()
            ),
        );
    }
    let spanning = facts
        .tree
        .as_ref()
        .is_some_and(|tree| tree.enabled != Some(false));
    if !spanning || facts.stp.is_empty() {
        return;
    }
    for port in google {
        let Some(state) = facts.stp.iter().find(|state| state.port == port) else {
            continue;
        };
        report.check(
            state.is_designated() && state.is_forwarding() == Some(true),
            Severity::Problem,
            "Nest",
            format!("port {port}, with Google devices, forwards"),
            format!(
                "port {port}, with Google devices, is {}/{} in spanning tree, and has to be \
                 Designated/Forwarding",
                state.role.as_deref().unwrap_or("unknown"),
                state.state.as_deref().unwrap_or("unknown")
            ),
        );
        report.check(
            state.edge_configured == Some(true) && state.cost_configured == Some(1),
            Severity::Problem,
            "Nest",
            format!("port {port} is set to be an edge port of cost 1"),
            format!(
                "port {port}, with Google devices, has to be an edge port of cost 1. \
                 `set rstp.{port} edgePortConf=Yes pathCost=1`"
            ),
        );
    }
}

fn judge_loops(facts: &Facts, report: &mut Report) {
    let bad: Vec<_> = facts
        .loops
        .iter()
        .filter(|state| state.is_normal() == Some(false))
        .collect();
    for state in &bad {
        report.add(
            Severity::Problem,
            "loop",
            format!(
                "loopback detection says {} about port {}",
                state.state.as_deref().unwrap_or("nothing"),
                state.port
            ),
        );
    }
    let all_told = facts.loops.iter().all(|state| state.is_normal().is_some());
    if bad.is_empty() && !facts.loops.is_empty() && all_told {
        report.add(Severity::Good, "loop", "no loops were detected".to_owned());
    }
}

fn judge_modules(facts: &Facts, report: &mut Report) {
    for (port, module) in &facts.sfps {
        let Some(module) = module else {
            continue;
        };
        let up = facts
            .ports
            .iter()
            .find(|status| status.port == *port)
            .and_then(|status| status.up);
        let mut wrong = Vec::new();
        if module.tx_fault == Some(true) {
            wrong.push("the laser failed".to_owned());
        }
        if module.rx_lost == Some(true) && up != Some(true) {
            wrong.push("no light is received".to_owned());
        }
        if let Some(alarms) = module.alarms.as_ref().filter(|text| !text.is_empty()) {
            wrong.push(format!("alarm: {alarms}"));
        }
        for text in &wrong {
            report.add(
                Severity::Problem,
                "module",
                format!("the module in port {port}: {text}"),
            );
        }
        if let Some(warnings) = module.warnings.as_ref().filter(|text| !text.is_empty()) {
            report.add(
                Severity::Notice,
                "module",
                format!("the module in port {port}: warning: {warnings}"),
            );
        } else if wrong.is_empty() && module.is_fine() == Some(true) {
            report.add(
                Severity::Good,
                "module",
                format!("the module in port {port} has nothing to complain about"),
            );
        } else if module.present.is_none() {
            report.add(
                Severity::Notice,
                "module",
                format!("the switch does not tell whether there is a module in port {port}"),
            );
        } else if wrong.is_empty() && module.measures != Some(false) && module.is_fine().is_none() {
            report.add(
                Severity::Notice,
                "module",
                format!("the switch does not tell how the module in port {port} is"),
            );
        }
    }
}

/// What the switch does to packets beyond forwarding them. `docs/switch-analysis.md` has why it is off.
fn judge_features(facts: &Facts, report: &mut Report) {
    for (area, name) in [
        (Area::Igmp, "IGMP snooping"),
        (Area::MulticastFilter, "the multicast filter"),
        (Area::DhcpSnooping, "DHCP snooping"),
        (Area::Dos, "protection from attacks"),
        (Area::Qos, "quality of service"),
        (Area::Loops, "loopback detection"),
        (Area::Lldp, "LLDP"),
    ] {
        let Some(on) = facts
            .settings
            .get(&area)
            .and_then(|settings| settings.is_on(None, "enable"))
        else {
            continue;
        };
        report.check(
            !on,
            Severity::Notice,
            "features",
            format!("{name} is off"),
            format!("{name} is on. It is not needed here. `set {area} enable=off`"),
        );
    }
    if let Some(storm) = facts.settings.get(&Area::Storm) {
        let limited: BTreeSet<_> = storm
            .values
            .iter()
            .filter(|(_, value)| value.as_u64().is_some_and(|kbps| kbps > 0))
            .filter_map(|(key, _)| key.port)
            .collect();
        let limited: Vec<_> = limited.into_iter().collect();
        let told = !storm.values.is_empty() && storm.values.values().all(Value::is_u64);
        if !limited.is_empty() || told {
            report.check(
                limited.is_empty(),
                Severity::Notice,
                "features",
                "storm control is off",
                format!(
                    "storm control is on at {}. It can throttle what Nest units need. \
                     `set storm.PORTS broadcast=0 unknownMulticast=0 unknownUnicast=0`",
                    list(&limited)
                ),
            );
        }
    }
    let on = |area: Area, name: &str| {
        let settings = facts.settings.get(&area)?;
        settings.is_on(None, name)
    };
    if let Some(telnet) = on(Area::Cli, "telnetEnable") {
        report.check(
            !telnet,
            Severity::Notice,
            "access",
            "Telnet is off",
            "Telnet is on, which sends the password in plain text. `set cli telnetEnable=off`",
        );
    }
    if on(Area::Web, "httpsEnable") == Some(true) {
        report.add(
            Severity::Notice,
            "access",
            "HTTPS is on. This tool only talks HTTP, so do not turn that off".to_owned(),
        );
    }
}

fn judge_counters(facts: &Facts, report: &mut Report) {
    let mut bad = 0;
    let mut silent = Vec::new();
    for counters in &facts.counters {
        let (errors, discards) = (counters.errors(), counters.tx.discards);
        if errors.is_none() || discards.is_none() {
            silent.push(counters.port);
        }
        let frames = [
            counters.tx.unicast,
            counters.tx.multicast,
            counters.tx.broadcast,
        ]
        .iter()
        .flatten()
        .fold(0_u64, |sum, value| sum.saturating_add(*value));
        if let Some(errors) = errors.filter(|errors| *errors > 0) {
            bad += 1;
            report.add(
                Severity::Notice,
                "counters",
                format!(
                    "port {} had {errors} frames with errors since the counters started. `monitor` tells whether \
                     there are more",
                    counters.port
                ),
            );
        }
        let discards = discards.unwrap_or_default();
        let share = discards as f64 / (frames.max(1)) as f64;
        if discards > 0 && share > NOTABLE_DISCARDS {
            bad += 1;
            report.add(
                Severity::Notice,
                "counters",
                format!(
                    "port {} discarded {discards} frames, {:.2}% of what it sent",
                    counters.port,
                    share * 100.0
                ),
            );
        }
    }
    if !silent.is_empty() {
        report.add(
            Severity::Notice,
            "counters",
            format!(
                "the switch does not tell the errors and discards of {}",
                list(&silent)
            ),
        );
    } else if bad == 0 && !facts.counters.is_empty() {
        report.add(
            Severity::Good,
            "counters",
            "no port has many errors or discards".to_owned(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const OTHER: Mac = Mac::new([2, 0, 0, 0, 0, 2]);

    fn nest(number: u8) -> Mac {
        Mac::new([0xb8, 0x7b, 0xd4, 0, 0, number])
    }

    fn stp(number: u8, role: &str, state: &str) -> StpPort {
        StpPort::parse(&json!({
            "portID": number.to_string(), "portRole": role, "portState": state, "pathCost": 1,
            "edgePortConf": "Yes",
        }))
        .unwrap()
    }

    fn port(number: u8, speed: &str) -> PortStatus {
        PortStatus::parse(&json!({
            "portID": number.to_string(), "enable": true, "linkSpeed": speed, "linkSpeedConf": "Auto",
        }))
        .unwrap()
    }

    fn settings(area: Area, raw: Value) -> (Area, AreaSettings) {
        (area, AreaSettings::new(area, &raw))
    }

    /// A switch with nothing to complain about.
    fn facts() -> Facts {
        let off = || json!({"enable": false});
        let seen = |number: u8, mac| MacEntry {
            port: Some(PortId::Physical(number)),
            mac: Some(mac),
            vlan: Some(1),
            fixed: Some(false),
        };
        Facts {
            key: "switch".to_owned(),
            system: Some(SystemInfo::parse(&json!({
                "modelName": "TEG-3102WS", "firmwareVersion": KNOWN_FIRMWARE, "upTime": 100_000,
                "macAddr": "02:00:00:00:00:01", "totalPorts": 10, "fiberPortCount": 2,
                "systemDateTime": "Mon Nov 30 2026", "isFirstLogin": false, "temperature": 45,
            }))),
            load: Some(Load::parse(&json!({"cpuUtil": {"idle": 95.0}}))),
            board: Some(Board::parse(&json!({"sensorType": "LM63_I2C"}))),
            ports: vec![port(1, "1G"), port(2, "Disabled"), port(9, "10G")],
            counters: vec![
                Counters::parse(&json!({"portNo": 1, "tx_unicast_frames": "1000000",
                "tx_discard_frames": "1", "rx_error_frames": "0"}))
                .unwrap(),
            ],
            tree: Some(SpanningTree::parse(&json!({
                "enable": true, "protocol": "rstp", "globalStpSettings": {"priority": 4096},
                "rootBridge": {"rootAddr": "02:00:00:00:00:01"},
                "stpPortCounter": [{"portID": "1", "invalidBPDU": 0}],
            }))),
            stp: vec![
                stp(1, "Designated", "Forwarding"),
                stp(2, "Disabled", "Discarding"),
                stp(9, "Designated", "Forwarding"),
            ],
            macs: vec![seen(1, nest(1)), seen(9, nest(2))],
            loops: LoopState::parse_all(
                &json!({"status": [{"portNo": 1, "portStatus": "Normal"}]}),
            ),
            sfps: [(
                PortId::Physical(9),
                Sfp::parse(
                    &json!({"SFP": {"Present": true}, "DDM": {"RxLOSState": false,
                    "TxFaultState": false, "AlarmFlag": "", "WarnFlag": ""}}),
                ),
            )]
            .into(),
            settings: [
                settings(Area::Eee, json!([{"portNo": 1, "enable": false}])),
                settings(Area::Loops, off()),
                settings(Area::Igmp, off()),
                settings(Area::MulticastFilter, off()),
                settings(Area::DhcpSnooping, off()),
                settings(Area::Dos, off()),
                settings(Area::Qos, off()),
                settings(Area::Lldp, off()),
                settings(Area::Storm, json!([{"portNo": 1, "broadcast": 0}])),
                settings(Area::Cli, json!({"telnetEnable": false, "sshEnable": true})),
                settings(Area::Web, json!({"httpEnable": true, "httpsEnable": false})),
            ]
            .into(),
            default_password: Some(false),
            remembers: true,
            switches: vec![OTHER],
            ..Facts::default()
        }
    }

    fn bad(facts: &Facts) -> Vec<Finding> {
        judge(facts)
            .into_iter()
            .filter(|finding| finding.severity > Severity::Good)
            .collect()
    }

    #[test]
    fn a_good_switch_is_good() {
        assert!(bad(&facts()).is_empty(), "{:?}", bad(&facts()));
        assert!(judge(&facts()).len() > 15);
        // And nothing can be said about a switch that tells nothing.
        assert!(judge(&Facts::default()).is_empty());
    }

    /// Answers with other names than expected must not look like a healthy switch.
    #[test]
    fn nothing_is_good_that_was_not_told() {
        let facts = Facts {
            system: Some(SystemInfo::default()),
            load: Some(Load::default()),
            board: Some(Board::default()),
            ports: vec![
                port(1, "ExtSpeed"),
                PortStatus::parse(&json!({"portID": "2"})).unwrap(),
            ],
            counters: vec![Counters::parse(&json!({"portNo": 1})).unwrap()],
            tree: Some(SpanningTree::default()),
            stp: vec![StpPort::parse(&json!({"portID": "1"})).unwrap()],
            macs: Vec::new(),
            loops: LoopState::parse_all(&json!({"status": [{"portNo": 1}]})),
            sfps: [
                (PortId::Physical(9), Sfp::parse(&json!(null))),
                (
                    PortId::Physical(10),
                    Sfp::parse(&json!({"SFP": {"Present": true}})),
                ),
            ]
            .into(),
            settings: JUDGED
                .iter()
                .map(|area| settings(*area, json!([{"portNo": 1, "other": 1}])))
                .collect(),
            ..Facts::default()
        };
        let good: Vec<_> = judge(&facts)
            .into_iter()
            .filter(|finding| finding.severity == Severity::Good)
            .collect();
        assert!(good.is_empty(), "{good:?}");
        let found = bad(&facts);
        for text in [
            "port 1 has a link of a speed that this tool does not know",
            "errors and discards of port 1",
            "whether Energy Efficient Ethernet is on",
            "whether spanning tree is on",
            "whether there is a module in port 9",
            "how the module in port 10 is",
        ] {
            assert!(
                found.iter().any(|finding| finding.text.contains(text)),
                "{text}: {found:?}"
            );
        }
        // Empty lists are no better than none.
        let empty = Facts {
            settings: JUDGED
                .iter()
                .map(|area| settings(*area, json!([])))
                .collect(),
            tree: Some(SpanningTree {
                ..SpanningTree::default()
            }),
            ..Facts::default()
        };
        let good = judge(&empty)
            .into_iter()
            .filter(|finding| finding.severity == Severity::Good);
        assert_eq!(good.count(), 0);
    }

    #[test]
    fn a_switch_that_cannot_be_reached_is_a_problem() {
        let facts = Facts::none("switch2", &Error::LockedOut);
        let found = judge(&facts);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity, Severity::Problem);
        assert!(found[0].text.contains("no logins"), "{found:?}");
    }

    /// Each of these is wrong in one way, and has to lead to one finding.
    #[test]
    fn each_rule_notices() {
        use Severity::{Notice, Problem};
        type Case = (Severity, &'static str, fn(&mut Facts));
        fn system(facts: &mut Facts) -> &mut SystemInfo {
            facts.system.as_mut().unwrap()
        }
        fn tree(facts: &mut Facts) -> &mut SpanningTree {
            facts.tree.as_mut().unwrap()
        }
        fn changes() -> Unsaved {
            let mut changes = Unsaved::default();
            changes.others.insert("something".to_owned());
            changes
        }
        fn writing() -> WriteRecord {
            let record = json!({
                "mac": "02:00:00:00:00:01", "partition": 2, "version": "1.00.17", "sha256": "", "unix_time": 1,
                "uptime_s": 1, "before": {}, "expected": {},
            });
            serde_json::from_value(record).unwrap()
        }
        fn turn_on(facts: &mut Facts, area: Area) {
            let on = json!({"enable": true});
            facts.settings.insert(area, AreaSettings::new(area, &on));
        }
        let cases: &[Case] = &[
            (Problem, "on at port 1", |facts| {
                let eee = json!([{"portNo": 1, "enable": true}, {"portNo": 2, "enable": false}]);
                facts
                    .settings
                    .insert(Area::Eee, AreaSettings::new(Area::Eee, &eee));
            }),
            (Problem, "spanning tree is off", |facts| {
                tree(facts).enabled = Some(false);
            }),
            (Problem, "mode is mstp", |facts| {
                tree(facts).protocol = Some("mstp".to_owned());
            }),
            (Notice, "priority is 32768", |facts| {
                tree(facts).priority = Some(32768);
            }),
            (Notice, "cannot be told whether this", |facts| {
                facts.stp.clear();
            }),
            (Notice, "whether spanning tree is on", |facts| {
                tree(facts).enabled = None;
            }),
            (Notice, "cannot be told what it is", |facts| {
                facts.stp[2] = stp(9, "Root", "Forwarding");
                tree(facts).root.mac = None;
            }),
            (Notice, "were not understood", |facts| {
                tree(facts).bpdus[0].invalid = Some(CONFUSED);
            }),
            (Problem, "neither of the switches", |facts| {
                facts.stp[2] = stp(9, "Root", "Forwarding");
                tree(facts).root.mac = Some(Mac::new([0xb8, 0x7b, 0xd4, 0, 0, 9]));
            }),
            (Notice, "not an SFP+ port", |facts| {
                facts.stp.push(stp(5, "Root", "Forwarding"));
                tree(facts).root.mac = Some(OTHER);
            }),
            (Problem, "blocks port 5", |facts| {
                facts.stp.push(stp(5, "Alternate", "Discarding"));
            }),
            (Problem, "Designated/Forwarding", |facts| {
                facts.stp[0] = stp(1, "Designated", "Discarding");
            }),
            (Problem, "edge port of cost 1", |facts| {
                facts.stp[0].edge_configured = Some(false);
            }),
            (Problem, "edge port of cost 1", |facts| {
                facts.stp[0].cost_configured = Some(20000);
            }),
            (Problem, "loopback detection says Loop", |facts| {
                facts.loops[0].state = Some("Loop".to_owned());
            }),
            (Problem, "devices were seen there", |facts| {
                let mut seen = facts.macs[0].clone();
                seen.port = Some(PortId::Physical(2));
                seen.mac = Some(OTHER);
                facts.macs.push(seen);
            }),
            (Problem, "at two ports at once", |facts| {
                let mut twin = facts.macs[0].clone();
                twin.port = Some(PortId::Physical(9));
                facts.macs.push(twin);
            }),
            (Problem, "no light", |facts| {
                facts.ports[2] = port(9, "Disabled");
                facts.macs.remove(1);
                let module = facts.sfps.values_mut().next().unwrap();
                module.as_mut().unwrap().rx_lost = Some(true);
            }),
            (Problem, "laser failed", |facts| {
                let module = facts.sfps.values_mut().next().unwrap();
                module.as_mut().unwrap().tx_fault = Some(true);
            }),
            (Problem, "alarm: RxPWR Low", |facts| {
                let module = facts.sfps.values_mut().next().unwrap();
                module.as_mut().unwrap().alarms = Some("RxPWR Low".to_owned());
            }),
            (Notice, "warning: Temp High", |facts| {
                let module = facts.sfps.values_mut().next().unwrap();
                module.as_mut().unwrap().warnings = Some("Temp High".to_owned());
            }),
            (Problem, "password is still", |facts| {
                system(facts).first_login = Some(true);
            }),
            (Problem, "password is still", |facts| {
                facts.default_password = Some(true);
            }),
            (Notice, "100 Mbps", |facts| {
                facts.ports[0] = port(1, "100M_F")
            }),
            (Notice, "half duplex", |facts| {
                facts.ports[0] = port(1, "100M_H")
            }),
            (Notice, "1000 Mbps", |facts| facts.ports[2] = port(9, "1G")),
            (Notice, "forced speed", |facts| {
                facts.ports[0].configured_speed = Some("1G".to_owned());
            }),
            (Notice, "turned off", |facts| {
                facts.ports[1].enabled = Some(false)
            }),
            (Notice, "IGMP snooping is on", |facts| {
                turn_on(facts, Area::Igmp)
            }),
            (Notice, "multicast filter is on", |facts| {
                turn_on(facts, Area::MulticastFilter);
            }),
            (Notice, "DHCP snooping is on", |facts| {
                turn_on(facts, Area::DhcpSnooping)
            }),
            (Notice, "attacks is on", |facts| turn_on(facts, Area::Dos)),
            (Notice, "service is on", |facts| turn_on(facts, Area::Qos)),
            (Notice, "LLDP is on", |facts| turn_on(facts, Area::Lldp)),
            (Notice, "detection is on", |facts| {
                turn_on(facts, Area::Loops)
            }),
            (Notice, "storm control is on at port 1", |facts| {
                let storm = json!([{"portNo": 1, "broadcast": 16}]);
                facts
                    .settings
                    .insert(Area::Storm, AreaSettings::new(Area::Storm, &storm));
            }),
            (Notice, "Telnet is on", |facts| {
                let cli = json!({"telnetEnable": true});
                facts
                    .settings
                    .insert(Area::Cli, AreaSettings::new(Area::Cli, &cli));
            }),
            (Notice, "HTTPS is on", |facts| {
                let web = json!({"httpsEnable": true});
                facts
                    .settings
                    .insert(Area::Web, AreaSettings::new(Area::Web, &web));
            }),
            (Notice, "`clock set` sets it", |facts| {
                system(facts).clock = Some("Sat Jan 1 2000".to_owned());
            }),
            (Problem, "`firmware watch -s switch` waits", |facts| {
                facts.writing = Some(writing());
            }),
            (
                Notice,
                "another run writes firmware to partition 2",
                |facts| {
                    facts.writing = Some(writing());
                    facts.writer_is_there = true;
                },
            ),
            (
                Problem,
                "do not restart the switch, and do not pull its plug: x",
                |facts| {
                    facts.no_restart = Some("x".to_owned());
                },
            ),
            (
                Notice,
                "somebody else wrote firmware since the last start that this tool knows of (x)",
                |facts| {
                    facts.foreign_write = Some("x".to_owned());
                },
            ),
            (Problem, "in the middle of 1 changes", |facts| {
                facts.unfinished = Some(Unfinished {
                    changes: changes(),
                    running: false,
                });
            }),
            (Notice, "another run is changing 1", |facts| {
                facts.unfinished = Some(Unfinished {
                    changes: changes(),
                    running: true,
                });
            }),
            (Notice, "not saved to flash", |facts| {
                let mut unsaved = Unsaved::default();
                unsaved.others.insert("the password".to_owned());
                facts.unsaved = Some(unsaved);
            }),
            (Notice, "firmware v9", |facts| {
                system(facts).firmware = Some("v9".to_owned());
            }),
            (Notice, "idle for 10%", |facts| {
                facts.load.as_mut().unwrap().cpu_idle_percent = Some(10.0);
            }),
            (Notice, "restarted 5 minutes ago", |facts| {
                system(facts).uptime_s = Some(300);
            }),
            (Notice, "80 °C", |facts| system(facts).celsius = Some(80.0)),
            (Notice, "7 frames with errors", |facts| {
                facts.counters[0].rx.errors = Some(7);
            }),
            (Notice, "discarded 1000 frames", |facts| {
                facts.counters[0].tx.discards = Some(1000);
            }),
            (Problem, "ports: no answer", |facts| {
                facts.unread.push("ports: no answer".to_owned());
            }),
        ];
        for (severity, text, change) in cases {
            let mut facts = facts();
            change(&mut facts);
            let found = bad(&facts);
            assert_eq!(found.len(), 1, "{text}: {found:?}");
            assert!(found[0].text.contains(text), "{text}: {found:?}");
            assert_eq!(found[0].severity, *severity, "{text}");
        }
    }

    #[test]
    fn the_second_switch_has_the_first_one_as_its_root() {
        let mut facts = facts();
        facts.stp[2] = stp(9, "Root", "Forwarding");
        let tree = facts.tree.as_mut().unwrap();
        tree.priority = Some(32768);
        tree.root.mac = Some(OTHER);
        assert!(bad(&facts).is_empty(), "{:?}", bad(&facts));
        // An address of the vendor that is not the one the switch calls its own.
        tree_root(&mut facts, Mac::new([0x78, 0x2d, 0x7e, 0, 0, 1]));
        assert!(bad(&facts).is_empty(), "{:?}", bad(&facts));
        // Nest units behind the fiber are the other switch's business.
        facts
            .macs
            .retain(|entry| entry.port == Some(PortId::Physical(9)));
        assert!(bad(&facts).is_empty(), "{:?}", bad(&facts));
    }

    fn tree_root(facts: &mut Facts, mac: Mac) {
        facts.tree.as_mut().unwrap().root.mac = Some(mac);
    }

    /// The same limit as for the log and for `clock`.
    #[test]
    fn clocks_that_nobody_set_are_noticed_after_years() {
        for (clock, count) in [
            ("Sat Jan 01 2000 01:59:59 (UTC +00:00 )", 1),
            ("Fri Dec 31 1999 19:00:00 (UTC -05:00 )", 1),
            ("Fri Mar 01 2002 00:00:00 (UTC +00:00 )", 1),
            ("Tue Dec 31 2019 23:59:59 (UTC +00:00 )", 1),
            ("Wed Jan 01 2020 00:00:00 (UTC +00:00 )", 0),
            ("Mon Nov 30 2026 20:00:19 (UTC +00:00 )", 0),
            // It cannot be told.
            ("", 0),
            ("soon", 0),
        ] {
            let mut facts = facts();
            facts.system.as_mut().unwrap().clock = Some(clock.to_owned());
            assert_eq!(bad(&facts).len(), count, "{clock}");
        }
    }

    #[test]
    fn the_temperature_needs_a_sensor() {
        let mut facts = facts();
        facts.system.as_mut().unwrap().celsius = Some(99.0);
        facts.board = Some(Board::parse(&json!({"sensorType": "NONE"})));
        assert!(bad(&facts).is_empty());
    }

    #[test]
    fn problems_come_first() {
        let mut facts = facts();
        facts.system.as_mut().unwrap().firmware = None;
        facts.default_password = Some(true);
        let severities: Vec<_> = judge(&facts)
            .iter()
            .map(|finding| finding.severity)
            .collect();
        assert!(severities.is_sorted_by(|a, b| a >= b), "{severities:?}");
    }
}
