//! Reading, comparing and changing settings.
//!
//! What is known about how the switch takes changes:
//!
//! * It answers success to some changes that it ignores. So every change is read back.
//! * A change of a port is made field by field. A refused one can leave the first fields changed. So a refusal
//!   is also followed by reading back, and by undoing what is there.
//! * It is not known for sure what becomes of the values that a request does not have. So the rest of the area is
//!   compared as well, and what can do harm is undone.
//! * Changes of EEE and of the frame size are jobs that run after the answer. Their result is in a file that
//!   the answer names. The settings can be the old ones for a while. Nothing can cancel a job. A job that nobody
//!   knows the result of can still change something later.
//! * Nothing that is sent here reaches the flash. A power cycle undoes it, unless somebody saves. The switch's
//!   own web page saves after each of its changes.

use std::collections::BTreeSet;
use std::collections::btree_map::{BTreeMap, Entry};
use std::fmt;
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use tokio::time::{Instant, sleep};

use crate::api::Request;
use crate::area::{Area, Field, Risk};
use crate::client::{Identity, JobResult, Switch};
use crate::error::{Aftermath, Error, Result};
use crate::guard::Watch;
use crate::json::Lenient;
use crate::mac::Mac;
use crate::port::{PortId, parse_ports};
use crate::status::{MacEntry, PortStatus};
use crate::store::{Memory, Unsaved, WriterLock};

/// How often settings are read at least until they are believed not to be the new ones, however long that takes. The
/// switch can show old ones for a while.
pub(crate) const READ_BACKS: u32 = 4;

/// How often to try to put old settings back.
const RECOVERY_PASSES: u32 = 3;

/// The name of a setting within its area.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    /// The port, if each port has the setting.
    pub port: Option<PortId>,
    /// The name, such as `enable` or `vlan.1.enable`.
    pub name: String,
}

impl Key {
    /// The name of a setting.
    pub fn new(port: Option<PortId>, name: impl Into<String>) -> Self {
        Self {
            port,
            name: name.into(),
        }
    }
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => write!(f, "{port}.{}", self.name),
            None => f.write_str(&self.name),
        }
    }
}

impl Serialize for Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// The settings of an area. Values that show a state are left out.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AreaSettings {
    /// The area.
    pub area: Area,
    /// The values.
    pub values: BTreeMap<Key, Value>,
}

impl AreaSettings {
    /// Takes the settings out of what the switch tells about the area.
    #[must_use]
    pub fn new(area: Area, raw: &Value) -> Self {
        Self {
            area,
            values: area.extract(raw),
        }
    }

    /// A setting's value.
    #[must_use]
    pub fn get(&self, port: Option<PortId>, name: &str) -> Option<&Value> {
        self.values.get(&Key::new(port, name))
    }

    /// Whether something is on. `None` if the switch does not tell.
    #[must_use]
    pub fn is_on(&self, port: Option<PortId>, name: &str) -> Option<bool> {
        self.get(port, name).and_then(Value::as_bool)
    }

    /// The ports that have settings.
    #[must_use]
    pub fn ports(&self) -> Vec<PortId> {
        let mut ports: Vec<_> = self.values.keys().filter_map(|key| key.port).collect();
        ports.dedup();
        ports
    }

    /// What changed from `self` to `after`.
    #[must_use]
    pub fn diff(&self, after: &Self) -> Vec<Diff> {
        let keys: BTreeSet<_> = self.values.keys().chain(after.values.keys()).collect();
        keys.into_iter()
            .filter_map(|key| {
                let (old, new) = (self.values.get(key), after.values.get(key));
                let same = match (old, new) {
                    (Some(old), Some(new)) => self.area.same(&key.name, old, new),
                    _ => false,
                };
                (!same).then(|| Diff {
                    area: self.area,
                    key: key.clone(),
                    before: old.cloned(),
                    after: new.cloned(),
                })
            })
            .collect()
    }
}

/// A setting that differs.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Diff {
    /// The area.
    pub area: Area,
    /// The setting.
    pub key: Key,
    /// The old value. `None` when there was none.
    pub before: Option<Value>,
    /// The new value. `None` when there is none.
    pub after: Option<Value>,
}

impl Diff {
    /// The description of the setting, if it can be changed.
    #[must_use]
    pub fn field(&self) -> Option<&'static Field> {
        self.area.field(&self.key.name)
    }
}

impl fmt::Display for Diff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |value: &Option<Value>| match value {
            Some(value) => value.to_string(),
            None => "(absent)".to_owned(),
        };
        write!(
            f,
            "{}.{}: {} -> {}",
            self.area,
            self.key,
            show(&self.before),
            show(&self.after)
        )
    }
}

/// A setting to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The area.
    pub area: Area,
    /// The port, if each port has the setting.
    pub port: Option<PortId>,
    /// The name of the setting.
    pub name: String,
    /// The new value, as a person would type it.
    pub value: String,
}

impl Change {
    /// A change of a setting of the whole switch.
    pub fn new(area: Area, name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            area,
            port: None,
            name: name.into(),
            value: value.into(),
        }
    }

    /// A change of a setting of a port.
    pub fn of_port(
        area: Area,
        port: PortId,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            port: Some(port),
            ..Self::new(area, name, value)
        }
    }

    /// Changes from a target such as `stp` or `rstp.1-3`, and assignments such as `pathCost=1`.
    ///
    /// # Errors
    ///
    /// When the target or an assignment is malformed. Whether the settings exist is checked by [`Switch::plan`].
    pub fn parse(target: &str, assignments: &[impl AsRef<str>]) -> Result<Vec<Self>> {
        let bad = |what: String| Error::Invalid { what };
        let (area, ports) = match target.split_once('.') {
            Some((area, ports)) => (area, Some(ports)),
            None => (target, None),
        };
        let area: Area = area
            .parse()
            .map_err(|error: crate::area::NotAnArea| bad(error.to_string()))?;
        let ports = match ports {
            Some(ports) => parse_ports(ports)
                .map_err(|error| bad(error.to_string()))?
                .into_iter()
                .map(Some)
                .collect(),
            None => vec![None],
        };
        let mut changes = Vec::new();
        for port in ports {
            for assignment in assignments {
                let assignment = assignment.as_ref();
                let Some((name, value)) = assignment.split_once('=') else {
                    return Err(bad(format!("{assignment:?} is not of the form NAME=VALUE")));
                };
                changes.push(Self {
                    area,
                    port,
                    name: name.trim().to_owned(),
                    value: value.to_owned(),
                });
            }
        }
        Ok(changes)
    }

    /// Checks everything that can be checked without the switch.
    fn check(&self) -> Result<(&'static Field, Value)> {
        let area = self.area;
        if area.fields().is_empty() {
            return Err(Error::NotSettable {
                area,
                why: area.instead(),
            });
        }
        let field = area.field(&self.name).ok_or_else(|| Error::NoSuchSetting {
            area,
            name: self.name.clone(),
            known: area
                .fields()
                .iter()
                .map(|field| field.name.to_owned())
                .collect(),
        })?;
        if area.has_ports() != self.port.is_some() {
            return Err(Error::Ports {
                area,
                needed: area.has_ports(),
            });
        }
        let value = field
            .kind
            .parse(&self.value)
            .map_err(|why| Error::InvalidValue {
                area,
                name: self.name.clone(),
                value: self.value.clone(),
                why: format!("it has to be {why}"),
            })?;
        Ok((field, value))
    }
}

/// What a user has confirmed beyond the change itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Consent {
    /// Changes to the port that this computer is connected to.
    pub own_port: bool,
    /// Changes of which a guard cannot undo the damage.
    pub danger: bool,
}

/// One request of a plan.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    /// The area.
    pub area: Area,
    /// The port, if the area has ports.
    pub port: Option<PortId>,
    /// What changes.
    pub diffs: Vec<Diff>,
    /// What this can do to the network.
    pub risk: Risk,
}

impl Step {
    fn wanted(&self) -> BTreeMap<String, Value> {
        self.diffs
            .iter()
            .filter_map(|diff| Some((diff.key.name.clone(), diff.after.clone()?)))
            .collect()
    }

    pub(crate) fn wants(&self, name: &str) -> Option<&Value> {
        let diff = self.diffs.iter().find(|diff| diff.key.name == name)?;
        diff.after.as_ref()
    }

    /// The port whose link the step resets.
    pub(crate) fn reset_port(&self) -> Option<PortId> {
        let resets = |diff: &Diff| self.area.resets_link(&diff.key.name);
        self.port.filter(|_| self.diffs.iter().any(resets))
    }

    fn target(&self) -> String {
        match self.port {
            Some(port) => format!("{}.{port}", self.area),
            None => self.area.to_string(),
        }
    }
}

/// What would be sent to a switch, and why that is fine or not. Nothing was sent so far.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Plan {
    /// The switch.
    pub switch: Identity,
    /// The requests, in their order. Empty if the settings have the wanted values already.
    pub steps: Vec<Step>,
    /// What this can do to the network.
    pub risk: Risk,
    /// What a person should know before confirming.
    pub notes: Vec<String>,
    /// The settings before the change.
    #[serde(skip)]
    before: BTreeMap<Area, AreaSettings>,
    /// Whether this is what puts an unfinished change back.
    #[serde(skip)]
    finishes: bool,
}

impl Plan {
    /// Whether there is nothing to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Everything that changes.
    pub fn diffs(&self) -> impl Iterator<Item = &Diff> {
        self.steps.iter().flat_map(|step| &step.diffs)
    }

    /// The same plan as one that finishes what an earlier run left when it ended in the middle of a change. Other
    /// plans are refused then.
    #[must_use]
    pub fn finishing(mut self) -> Self {
        self.finishes = true;
        self
    }

    /// Whether the plan changes a setting itself.
    fn changes(&self, diff: &Diff) -> bool {
        self.diffs()
            .any(|planned| planned.area == diff.area && planned.key == diff.key)
    }

    /// Whether a difference matters after a part of the plan was made: the plan changes it, or it can do harm.
    fn is_about(&self, diff: &Diff) -> bool {
        diff.field()
            .is_some_and(|field| field.risk > Risk::Inert || self.changes(diff))
    }
}

/// A change that the switch made.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Applied {
    /// The switch.
    pub switch: Identity,
    /// What was asked for, and is different now.
    pub diffs: Vec<Diff>,
    /// What else is different now in the same areas, and does no harm.
    pub collateral: Vec<Diff>,
    /// What a person should know.
    pub notes: Vec<String>,
}

/// A future that tells when to stop, and that can be asked again after it did.
pub(crate) struct Stop<'a> {
    future: Pin<Box<dyn Future<Output = ()> + 'a>>,
    fired: bool,
}

impl<'a> Stop<'a> {
    pub(crate) fn new(future: impl Future<Output = ()> + 'a) -> Self {
        Self {
            future: Box::pin(future),
            fired: false,
        }
    }

    /// Ends when it is time to stop.
    pub(crate) async fn wait(&mut self) {
        if !self.fired {
            self.future.as_mut().await;
            self.fired = true;
        }
    }

    /// Whether it is time to stop.
    pub(crate) async fn is_now(&mut self) -> bool {
        tokio::select! {
            biased;
            () = self.wait() => true,
            () = std::future::ready(()) => false,
        }
    }

    /// Waits, and returns whether it is time to stop.
    pub(crate) async fn during(&mut self, time: std::time::Duration) -> bool {
        tokio::select! {
            biased;
            () = self.wait() => true,
            () = sleep(time) => false,
        }
    }
}

/// What was at a port before its link was reset.
#[derive(Debug, Clone, Default)]
pub(crate) struct Presence {
    up: bool,
    macs: Vec<Mac>,
}

impl Presence {
    fn of(port: PortId, ports: &[PortStatus], macs: &[MacEntry]) -> Self {
        let state = ports.iter().find(|status| status.port == port);
        Self {
            up: state.and_then(|status| status.up) == Some(true),
            macs: macs
                .iter()
                .filter(|entry| entry.port == Some(port))
                .filter_map(|entry| entry.mac)
                .collect(),
        }
    }

    /// Whether something is there again. Of the Nest units, if there were some.
    fn is_back(&self, now: &Self) -> bool {
        let nest: Vec<_> = self.macs.iter().filter(|mac| mac.is_google()).collect();
        if nest.is_empty() {
            self.macs.is_empty() || now.macs.iter().any(|mac| self.macs.contains(mac))
        } else {
            now.macs.iter().any(|mac| nest.contains(&mac))
        }
    }
}

impl Switch {
    /// Reads the settings of an area.
    ///
    /// # Errors
    ///
    /// When they cannot be read.
    pub async fn settings(&mut self, area: Area) -> Result<AreaSettings> {
        let raw = self.read_value(area).await?;
        Ok(AreaSettings::new(area, &raw))
    }

    /// Finds out what it takes to make changes. Only reads.
    ///
    /// # Errors
    ///
    /// When a change is not possible, when it needs a consent that is not there, or when the switch cannot be
    /// read or is another one than before.
    pub async fn plan(&mut self, changes: &[Change], consent: Consent) -> Result<Plan> {
        let checked: Vec<_> = changes
            .iter()
            .map(|change| change.check().map(|(field, value)| (change, field, value)))
            .collect::<Result<_>>()?;
        for (index, change) in changes.iter().enumerate() {
            let same = |other: &Change| {
                (other.area, other.port, &other.name) == (change.area, change.port, &change.name)
            };
            if changes.iter().take(index).any(same) {
                let key = Key::new(change.port, change.name.clone());
                return Err(Error::Invalid {
                    what: format!("{}.{key} is given more than once", change.area),
                });
            }
        }
        let switch = self.recognize().await?;
        let mut before = BTreeMap::new();
        let mut steps: Vec<Step> = Vec::new();
        for (change, field, value) in checked {
            let area = change.area;
            let settings = match before.entry(area) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(self.settings(area).await?),
            };
            if let Some(port) = change.port {
                let known = settings.ports();
                if !known.contains(&port) {
                    return Err(Error::NoSuchPort { area, port, known });
                }
            }
            let key = Key::new(change.port, change.name.clone());
            let old = settings.values.get(&key);
            if old.is_some_and(|old| area.same(&change.name, old, &value)) {
                continue;
            }
            let risk = area.risk(field, &value);
            let diff = Diff {
                area,
                key,
                before: old.cloned(),
                after: Some(value),
            };
            match steps
                .iter_mut()
                .find(|step| step.area == area && step.port == change.port)
            {
                Some(step) => {
                    step.diffs.push(diff);
                    step.risk = step.risk.max(risk);
                }
                None => steps.push(Step {
                    area,
                    port: change.port,
                    diffs: vec![diff],
                    risk,
                }),
            }
        }
        for step in &steps {
            if let Some(settings) = before.get(&step.area) {
                check_together(step, settings)?;
            }
        }
        let risk = steps
            .iter()
            .map(|step| step.risk)
            .max()
            .unwrap_or(Risk::Inert);
        if risk >= Risk::Dangerous && !consent.danger {
            return Err(Error::TooDangerous {
                what: "without spanning tree, the loop of the mesh can stop the whole network"
                    .to_owned(),
            });
        }
        self.refuse_trunk_members(&steps).await?;
        let mut notes = Vec::new();
        self.look_at_own_port(&steps, consent, &mut notes).await?;
        notes.extend(notes_about(&steps));
        Ok(Plan {
            switch,
            steps,
            risk,
            notes,
            before,
            finishes: false,
        })
    }

    /// Ports of a trunk cannot be changed by themselves. The switch refuses that halfway.
    async fn refuse_trunk_members(&mut self, steps: &[Step]) -> Result<()> {
        if steps.iter().all(|step| step.port.is_none()) {
            return Ok(());
        }
        let trunks = match self.read_value(Area::Lag).await {
            Ok(lag) => lag.list("portTrunkings").to_vec(),
            Err(Error::Unavailable { .. }) => return Ok(()),
            Err(error) => return Err(error),
        };
        for trunk in &trunks {
            let off = trunk.number("mode") == Some(0);
            let members = trunk.text("memberPorts").unwrap_or_default();
            let Ok(members) = parse_ports(&members) else {
                continue;
            };
            let number = trunk.number("lagID").and_then(|id| u8::try_from(id).ok());
            for port in steps.iter().filter_map(|step| step.port) {
                if !off && members.contains(&port) {
                    return Err(Error::TrunkMember {
                        port,
                        trunk: PortId::Trunk(number.unwrap_or_default()),
                    });
                }
            }
        }
        Ok(())
    }

    /// Refuses changes to the port that this computer is connected to.
    async fn look_at_own_port(
        &mut self,
        steps: &[Step],
        consent: Consent,
        notes: &mut Vec<String>,
    ) -> Result<()> {
        let risky: Vec<_> = steps
            .iter()
            .filter(|step| step.risk >= Risk::LinkReset)
            .filter_map(|step| step.port)
            .collect();
        if risky.is_empty() {
            return Ok(());
        }
        let own = self.own_port().await?;
        let why = match own {
            Some(own) if risky.contains(&own) => {
                format!("this computer reaches the switch through port {own}")
            }
            Some(_) => return Ok(()),
            None => {
                "it is not known which port this computer reaches the switch through".to_owned()
            }
        };
        if consent.own_port {
            notes.push(why);
            return Ok(());
        }
        Err(Error::OwnPort { why })
    }

    /// The port that this computer reaches the switch through. `None` if it cannot be told.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read.
    pub async fn own_port(&mut self) -> Result<Option<PortId>> {
        let Some(mac) = self.route().own_mac() else {
            return Ok(None);
        };
        let entries = self.mac_table().await?;
        Ok(entries
            .iter()
            .find(|entry| entry.mac == Some(mac))
            .and_then(|entry| entry.port))
    }

    /// Makes the changes of a plan one after the other, and verifies them. Puts everything back if one fails.
    ///
    /// Changes that reset links are made one port at a time, and wait until the port is back.
    ///
    /// `stop` ends the work early, and puts everything back. `progress` is told what is going on, and must not
    /// panic. This does not protect from changes that cut the connection. See [`Switch::apply_guarded`].
    ///
    /// # Errors
    ///
    /// When the changes cannot be made, or do not have the requested effect. [`Error::aftermath`] says what the
    /// settings are then. Errors without one happened before anything was sent.
    pub async fn apply(
        &mut self,
        plan: &Plan,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(&str),
    ) -> Result<Applied> {
        let _lock = self.begin_writing().await?;
        self.check_plan(plan).await?;
        let result = self
            .make(plan, &mut Stop::new(stop), &mut progress, None)
            .await;
        self.end_journal(plan, result.is_ok(), &mut progress);
        result
    }

    pub(crate) fn lock_writer(&self) -> Result<WriterLock> {
        match self.store() {
            Some(store) => store.lock_writer(),
            None => Ok(WriterLock::default()),
        }
    }

    /// Gets the right to change the switch, after making sure that it is the right one, and that no firmware is being
    /// written.
    pub(crate) async fn begin_writing(&mut self) -> Result<WriterLock> {
        let (lock, _) = self.lock_and_recognize().await?;
        self.firmware_memory(Some(&lock)).await?;
        self.refuse_while_writing()?;
        Ok(lock)
    }

    /// Makes sure that the switch is the one that the plan is for, and that its settings are the same. The caller has
    /// the lock.
    pub(crate) async fn check_plan(&mut self, plan: &Plan) -> Result<()> {
        self.check_still_patiently(&plan.switch).await?;
        if !plan.finishes && !plan.is_empty() {
            self.refuse_unfinished().await?;
        }
        let mut diffs = Vec::new();
        for (area, before) in &plan.before {
            // Others may be states that this library takes for settings.
            let changed = before.diff(&self.settings(*area).await?);
            diffs.extend(changed.into_iter().filter(|diff| diff.field().is_some()));
        }
        if diffs.is_empty() {
            Ok(())
        } else {
            Err(Error::Outdated { diffs })
        }
    }

    /// Makes sure that this still is a certain switch. Somebody could have moved a cable. Waits for one that is busy.
    async fn check_still_patiently(&mut self, expected: &Identity) -> Result<()> {
        let deadline = Instant::now() + self.timing().patience;
        loop {
            match self.check_still(expected.mac).await {
                Err(error) if error.is_temporary() && Instant::now() < deadline => {
                    sleep(self.timing().read_back_poll).await;
                }
                other => return other,
            }
        }
    }

    /// Makes the changes of a plan that was checked. The caller has the lock, and ends the journal.
    ///
    /// With `watch`, the network is looked at after each step, before the next one is made.
    pub(crate) async fn make(
        &mut self,
        plan: &Plan,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
        watch: Option<&Watch>,
    ) -> Result<Applied> {
        let mut making = Making::default();
        self.presences.clear();
        self.job_open = false;
        if !plan.is_empty() {
            self.look_at_all_ports(plan).await?;
            self.begin_journal(plan)?;
        }
        for (index, step) in plan.steps.iter().enumerate() {
            let mut result = if stop.is_now().await {
                Err(Error::Stopped {
                    outcome: Aftermath::Unchanged,
                })
            } else {
                self.make_step(plan, step, stop, progress, &mut making)
                    .await
            };
            let is_last = index + 1 == plan.steps.len();
            if result.is_ok()
                && !is_last
                && let (Some(watch), Some(made)) = (watch, plan.steps.get(..=index))
            {
                result = self.look_between(watch, made, stop, progress).await;
            }
            let Err(error) = result else {
                continue;
            };
            if !making.sent {
                return Err(error);
            }
            return Err(self.recover_from(error, plan, progress).await);
        }
        let mut applied = Applied {
            switch: plan.switch.clone(),
            diffs: Vec::new(),
            collateral: Vec::new(),
            notes: making.notes,
        };
        if plan.is_empty() {
            return Ok(applied);
        }
        let mut unasked = Vec::new();
        for (area, before) in &plan.before {
            // Each value was read back already. This is only about the others.
            let after = match self.settings_patiently(*area).await {
                Ok(after) => after,
                Err(error) => {
                    applied
                        .notes
                        .push(format!("{area} could not be read again: {}", error.chain()));
                    continue;
                }
            };
            for diff in before.diff(&after) {
                if plan.changes(&diff) {
                    applied.diffs.push(diff);
                } else if plan.is_about(&diff) {
                    unasked.push(diff);
                } else {
                    applied.collateral.push(diff);
                }
            }
        }
        if !unasked.is_empty() {
            let error = Error::Unasked {
                diffs: unasked,
                outcome: Aftermath::Unchanged,
            };
            return Err(self.recover_from(error, plan, progress).await);
        }
        // The change is made, whether that can be remembered or not. A guard has to go on.
        if let Err(error) = self.remember_unsaved(plan) {
            applied.notes.push(error.chain());
        }
        Ok(applied)
    }

    /// Puts everything back after a failure. Returns the failure with what came of it.
    async fn recover_from(
        &mut self,
        error: Error,
        plan: &Plan,
        progress: &mut dyn FnMut(&str),
    ) -> Error {
        progress(&format!("{}. Looking at what came of it", error.reason()));
        let outcome = self.recover(plan, progress).await;
        self.remember_aftermath(plan, &outcome, progress);
        error.with_aftermath(outcome)
    }

    async fn make_step(
        &mut self,
        plan: &Plan,
        step: &Step,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
        making: &mut Making,
    ) -> Result<()> {
        self.check_still_patiently(&plan.switch).await?;
        let now = self.settings(step.area).await?;
        let presence = match step.reset_port() {
            Some(port) => {
                let presence = self.presence(port).await?;
                // Also needed when the change is undone.
                self.presences.insert(port, presence.clone());
                Some((port, presence))
            }
            None => None,
        };
        let wanted = step.wanted();
        let request = Request::settings(step.area, step.port, &wanted, &now)?;
        progress(&format!("changing {}", step.target()));
        // Not to be interrupted, as it would not be known what the switch makes of it.
        let answer = self.send(&request).await;
        making.sent |= answer
            .as_ref()
            .map_or_else(|failure| failure.sent, |_| true);
        let mut open = false;
        let failure = match (answer, request.job) {
            (Ok(answer), Some(job)) => {
                progress("the switch is working on it");
                let limit = self.timing().job_limit;
                match self.wait_for_job(&request.what, &answer, job, limit).await {
                    Ok(JobResult::Done(_)) => None,
                    Ok(JobResult::Open) => {
                        open = true;
                        Some(Error::JobOpen {
                            what: step.target(),
                            outcome: Aftermath::Unchanged,
                        })
                    }
                    Err(Error::Api { code, message, .. }) => Some(Error::JobFailed {
                        what: step.target(),
                        code,
                        message,
                        outcome: Aftermath::Unchanged,
                    }),
                    Err(error) => {
                        open = true;
                        Some(error)
                    }
                }
            }
            (Ok(_), None) => None,
            (Err(failure), _) if !failure.sent => return Err(failure.error),
            (Err(failure), job) => match failure.error {
                Error::Api {
                    what,
                    code,
                    message,
                } => {
                    return Err(Error::Rejected {
                        what,
                        code,
                        message,
                        outcome: Aftermath::Unchanged,
                    });
                }
                error @ Error::Forbidden { .. } => return Err(error),
                // The switch may have made the change, whatever went wrong after that, or be about to.
                error => {
                    open = job.is_some();
                    Some(error)
                }
            },
        };
        let back = self.read_back(step.area, step.port, &wanted).await;
        self.job_open = open && !back.as_ref().is_ok_and(|(wrong, _)| wrong.is_empty());
        let after = match (back, failure) {
            (Ok((wrong, after)), None) if wrong.is_empty() => after,
            (Ok((wrong, after)), Some(failure)) if wrong.is_empty() => {
                making.notes.push(format!(
                    "{} has the new value, although there was an error: {}",
                    step.target(),
                    failure.reason()
                ));
                after
            }
            (Ok((wrong, _)), None) => {
                return Err(Error::NotApplied {
                    wrong,
                    outcome: Aftermath::Unchanged,
                });
            }
            (Ok(_), Some(failure)) => return Err(failure),
            (Err(error), failure) => return Err(failure.unwrap_or(error)),
        };
        // Before another port is touched.
        let unasked: Vec<_> = plan
            .before
            .get(&step.area)
            .map(|before| before.diff(&after))
            .unwrap_or_default()
            .into_iter()
            .filter(|diff| plan.is_about(diff) && !plan.changes(diff))
            .collect();
        if !unasked.is_empty() {
            return Err(Error::Unasked {
                diffs: unasked,
                outcome: Aftermath::Unchanged,
            });
        }
        if let Some((port, presence)) = presence {
            let note = self
                .wait_for_port(step, port, &presence, stop, progress)
                .await?;
            making.notes.extend(note);
        }
        Ok(())
    }

    /// Reads an area until it has the wanted values. Returns what is still wrong, with the wanted value in
    /// `before`, and what the settings are.
    pub(crate) async fn read_back(
        &mut self,
        area: Area,
        port: Option<PortId>,
        wanted: &BTreeMap<String, Value>,
    ) -> Result<(Vec<Diff>, AreaSettings)> {
        let deadline = Instant::now() + self.timing().read_back_limit;
        let mut reads = 0;
        loop {
            let now = self.settings_patiently(area).await?;
            reads += 1;
            let wrong: Vec<_> = wanted
                .iter()
                .filter_map(|(name, value)| {
                    let found = now.get(port, name);
                    (!found.is_some_and(|found| area.same(name, found, value))).then(|| Diff {
                        area,
                        key: Key::new(port, name.clone()),
                        before: Some(value.clone()),
                        after: found.cloned(),
                    })
                })
                .collect();
            if wrong.is_empty() || Instant::now() >= deadline && reads >= READ_BACKS {
                return Ok((wrong, now));
            }
            sleep(self.timing().read_back_poll).await;
        }
    }

    /// The settings of a plan that are not in effect any more, with the planned value in `before`.
    pub(crate) async fn not_in_effect(&mut self, plan: &Plan) -> Result<Vec<Diff>> {
        let mut gone = Vec::new();
        for step in &plan.steps {
            gone.extend(
                self.read_back(step.area, step.port, &step.wanted())
                    .await?
                    .0,
            );
        }
        Ok(gone)
    }

    /// Reads an area, while the switch may be busy, or its link down.
    async fn settings_patiently(&mut self, area: Area) -> Result<AreaSettings> {
        let deadline = Instant::now() + self.timing().patience;
        loop {
            match self.settings(area).await {
                Err(error) if error.is_temporary() && Instant::now() < deadline => {
                    sleep(self.timing().read_back_poll).await;
                }
                result => return result,
            }
        }
    }

    /// Remembers what is at the ports, if a plan can reset links.
    async fn look_at_all_ports(&mut self, plan: &Plan) -> Result<()> {
        let touches = |step: &Step| matches!(step.area, Area::Ports | Area::Eee);
        if !plan.steps.iter().any(touches) {
            return Ok(());
        }
        let ports = self.ports().await?;
        let macs = self.mac_table().await?;
        self.presences = ports
            .iter()
            .map(|status| (status.port, Presence::of(status.port, &ports, &macs)))
            .collect();
        Ok(())
    }

    async fn presence(&mut self, port: PortId) -> Result<Presence> {
        let ports = self.ports().await?;
        let macs = self.mac_table().await?;
        Ok(Presence::of(port, &ports, &macs))
    }

    /// Waits until a port is back after its link was reset: its link is up, and something that was there is
    /// there again. Returns what a person should know.
    ///
    /// Nest units always have something to say. Other devices may sleep, so they are only waited for for a while.
    async fn wait_for_port(
        &mut self,
        step: &Step,
        port: PortId,
        before: &Presence,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Option<String>> {
        // A port that is turned off does not come back. One that had no link need not get one.
        if !before.up
            || step.wants("enable") == Some(&Value::Bool(false)) && step.area == Area::Ports
        {
            return Ok(None);
        }
        let stopped = || Error::Stopped {
            outcome: Aftermath::Unchanged,
        };
        progress(&format!("waiting until port {port} is back"));
        if stop.during(self.timing().link_first).await {
            return Err(stopped());
        }
        let deadline = Instant::now() + self.timing().link_limit;
        let has_nest = before.macs.iter().any(Mac::is_google);
        let mut quiet_since = None;
        let mut seen = 0;
        loop {
            let why = match self.presence(port).await {
                Ok(now) if !now.up => {
                    quiet_since = None;
                    "its link is down".to_owned()
                }
                // Addresses are remembered for minutes, so a link that is about to go down also looks good.
                Ok(now) if before.is_back(&now) => {
                    seen += 1;
                    if seen >= 2 {
                        return Ok(None);
                    }
                    String::new()
                }
                Ok(_) => {
                    let since: Instant = *quiet_since.get_or_insert_with(Instant::now);
                    if !has_nest && since.elapsed() >= self.timing().link_quiet {
                        return Ok(Some(format!(
                            "port {port} has its link again, but no device was seen there yet"
                        )));
                    }
                    "its link is up, but nothing that was there is there again".to_owned()
                }
                Err(error) if error.is_about_login() => return Err(error),
                Err(error) => error.chain(),
            };
            if !why.is_empty() {
                seen = 0;
                if Instant::now() >= deadline {
                    return Err(Error::LinkLost {
                        port,
                        why,
                        outcome: Aftermath::Unchanged,
                    });
                }
            }
            if stop.during(self.timing().link_poll).await {
                return Err(stopped());
            }
        }
    }

    /// What is different from before a plan: what the plan changes, and whatever else in the same areas can do harm.
    async fn left_of(&mut self, plan: &Plan) -> Result<Vec<Diff>> {
        // Otherwise the settings of one switch would end up in another.
        self.check_still_patiently(&plan.switch).await?;
        let mut left = Vec::new();
        for (area, before) in &plan.before {
            let now = self.settings_patiently(*area).await?;
            left.extend(
                before
                    .diff(&now)
                    .into_iter()
                    .filter(|diff| plan.is_about(diff)),
            );
        }
        Ok(left)
    }

    /// The same, looking again and again before it is believed that nothing is different. The switch can show old
    /// settings for a while.
    async fn left_after_a_while(&mut self, plan: &Plan) -> Result<Vec<Diff>> {
        let time = if self.job_open {
            self.timing().job_late
        } else {
            self.timing().settle
        };
        let deadline = Instant::now() + time;
        let mut reads = 0;
        loop {
            let left = self.left_of(plan).await?;
            reads += 1;
            if !left.is_empty() || Instant::now() >= deadline && reads >= READ_BACKS {
                return Ok(left);
            }
            sleep(self.timing().read_back_poll).await;
        }
    }

    /// Puts the settings back that they were before a plan, in reverse order, one port at a time.
    ///
    /// Uses the session that there is. A login is only made if it ended.
    pub(crate) async fn recover(
        &mut self,
        plan: &Plan,
        progress: &mut dyn FnMut(&str),
    ) -> Aftermath {
        let mut changed: Option<Vec<Diff>> = None;
        for pass in 0..=RECOVERY_PASSES {
            let left = match self.left_after_a_while(plan).await {
                Ok(left) => left,
                Err(error) => return Aftermath::Unknown(error.chain()),
            };
            if left.is_empty() {
                if self.job_open {
                    return Aftermath::Unknown(
                        "the switch did not say that it is done with the change, so it may still make it"
                            .to_owned(),
                    );
                }
                return match changed {
                    Some(diffs) => Aftermath::RolledBack {
                        still_wrong: self.links_lost(plan, &diffs).await,
                        diffs,
                    },
                    None => Aftermath::Unchanged,
                };
            }
            // It was made after all.
            self.job_open = false;
            if pass == RECOVERY_PASSES {
                return Aftermath::LeftChanged(left);
            }
            for step in steps_back(plan, &left) {
                progress(&format!("putting {} back", step.target()));
                // The next pass finds out what came of it.
                if let Err(error) = self.put_back(plan, &step, progress).await {
                    if error.is_about_login() {
                        return Aftermath::Unknown(error.chain());
                    }
                    progress(&error.reason());
                }
            }
            changed.get_or_insert(left);
        }
        Aftermath::Unknown("the settings were not read again".to_owned())
    }

    async fn put_back(
        &mut self,
        plan: &Plan,
        step: &Step,
        progress: &mut dyn FnMut(&str),
    ) -> Result<()> {
        // Each time, as putting one port back can take minutes.
        self.check_still_patiently(&plan.switch).await?;
        let old = step.wanted();
        let now = self.settings_patiently(step.area).await?;
        let request = Request::settings(step.area, step.port, &old, &now)?;
        let answer = self.send(&request).await?;
        if let Some(job) = request.job {
            let limit = self.timing().job_limit;
            self.wait_for_job(&request.what, &answer, job, limit)
                .await?;
        }
        self.read_back(step.area, step.port, &old).await?;
        if let Some(port) = step.reset_port() {
            // The same wait, as another reset right after this one would make it worse.
            let presence = self.presences.get(&port).cloned().unwrap_or_default();
            let mut never = Stop::new(std::future::pending());
            self.wait_for_port(step, port, &presence, &mut never, progress)
                .await?;
        }
        Ok(())
    }

    /// Ports whose links were reset, had a link before, and have none now.
    async fn links_lost(&mut self, plan: &Plan, diffs: &[Diff]) -> Vec<String> {
        let touched: BTreeSet<_> = plan
            .diffs()
            .chain(diffs)
            .filter(|diff| diff.area.resets_link(&diff.key.name))
            .filter_map(|diff| diff.key.port)
            .filter(|port| self.presences.get(port).is_some_and(|before| before.up))
            .collect();
        if touched.is_empty() {
            return Vec::new();
        }
        match self.ports().await {
            Ok(ports) => ports
                .iter()
                .filter(|status| touched.contains(&status.port) && status.up != Some(true))
                .map(|status| format!("port {} has no link", status.port))
                .collect(),
            Err(error) => vec![format!("the ports cannot be read: {}", error.chain())],
        }
    }

    fn remember_unsaved(&self, plan: &Plan) -> Result<()> {
        if plan.finishes {
            // What an unfinished change left is not what was there before.
            return self.note_unsaved(|unsaved| plan.diffs().for_each(|diff| unsaved.settle(diff)));
        }
        self.note_unsaved(|unsaved| plan.diffs().for_each(|diff| unsaved.add(diff)))
    }

    /// Forgets about changes that were undone.
    pub(crate) fn forget_unsaved(&self, plan: &Plan) -> Result<()> {
        self.note_unsaved(|unsaved| plan.diffs().for_each(|diff| unsaved.take_back(diff)))
    }

    /// Remembers what a failed change left behind. Not being able to is not worse than the failure.
    pub(crate) fn remember_aftermath(
        &self,
        plan: &Plan,
        outcome: &Aftermath,
        progress: &mut dyn FnMut(&str),
    ) {
        let remembered = match outcome {
            Aftermath::LeftChanged(diffs) => self.forget_unsaved(plan).and_then(|()| {
                self.note_unsaved(|unsaved| diffs.iter().for_each(|diff| unsaved.add(diff)))
            }),
            Aftermath::Unknown(_) => self.remember_unsaved(plan),
            _ => self.forget_unsaved(plan),
        };
        if let Err(error) = remembered {
            progress(&error.chain());
        }
    }

    /// Remembers that something is not in the flash.
    pub(crate) fn note_unsaved(&self, change: impl FnOnce(&mut Unsaved)) -> Result<()> {
        let Some(store) = self.store() else {
            return Ok(());
        };
        store.update(|memory| note(&mut memory.unsaved, change))
    }

    /// Writes down what is about to be changed, in case this run ends in the middle.
    fn begin_journal(&self, plan: &Plan) -> Result<()> {
        let Some(store) = self.store().filter(|_| !plan.finishes) else {
            return Ok(());
        };
        store.update(|memory: &mut Memory| {
            memory.unfinished = None;
            note(&mut memory.unfinished, |changes| {
                plan.diffs().for_each(|diff| changes.add(diff));
            });
        })
    }

    /// Forgets what was written down, as this run knows and tells what came of it. What is left of it is among the
    /// changes that are not saved.
    pub(crate) fn end_journal(&self, plan: &Plan, good: bool, progress: &mut dyn FnMut(&str)) {
        let Some(store) = self.store().filter(|_| !plan.is_empty()) else {
            return;
        };
        // A change that could not be finished this time either stays what it is.
        if plan.finishes && !good {
            return;
        }
        if let Err(error) = store.update(|memory| memory.unfinished = None) {
            progress(&error.chain());
        }
    }

    /// Takes an unfinished change for what is meant to be. Only changes the memory of this tool.
    ///
    /// # Errors
    ///
    /// When a run is still at it, or when the switch cannot be read.
    pub async fn accept_unfinished(&mut self) -> Result<()> {
        let _lock = self.begin_writing().await?;
        let Some(store) = self.store().cloned() else {
            return Ok(());
        };
        let Some(changes) = store.load()?.unfinished else {
            return Ok(());
        };
        let mut left = Vec::new();
        for diff in changes.back() {
            let Ok(area) = diff.area.parse::<Area>() else {
                continue;
            };
            let now = self.settings(area).await?;
            let found = now
                .values
                .iter()
                .find(|(key, _)| key.to_string() == diff.name);
            if let Some((key, value)) = found {
                let old = diff.after;
                if !old
                    .as_ref()
                    .is_some_and(|old| area.same(&key.name, old, value))
                {
                    left.push(Diff {
                        area,
                        key: key.clone(),
                        before: old,
                        after: Some(value.clone()),
                    });
                }
            }
        }
        store.update(|memory| {
            memory.unfinished = None;
            note(&mut memory.unsaved, |unsaved| {
                left.iter().for_each(|diff| unsaved.add(diff));
            });
        })
    }
}

/// What was done so far, while a plan is made.
#[derive(Debug, Default)]
struct Making {
    /// Whether the switch may have got a change.
    sent: bool,
    /// What a person should know.
    notes: Vec<String>,
}

/// Changes a list of changes, and drops it if it is empty then.
fn note(list: &mut Option<Unsaved>, change: impl FnOnce(&mut Unsaved)) {
    let mut changes = list.take().unwrap_or_default();
    change(&mut changes);
    changes.unix_time = crate::unix_time();
    *list = Some(changes).filter(|changes| !changes.is_empty());
}

/// What it takes to undo differences, with the last step of a plan first. What the plan did not mean to change
/// comes before that.
fn steps_back(plan: &Plan, left: &[Diff]) -> Vec<Step> {
    let mut places: Vec<_> = Vec::new();
    for diff in left {
        let place = (diff.area, diff.key.port);
        if !places.contains(&place) {
            places.push(place);
        }
    }
    places.sort_by_key(|(area, port)| {
        let at = plan
            .steps
            .iter()
            .position(|step| step.area == *area && step.port == *port);
        std::cmp::Reverse(at.unwrap_or(usize::MAX))
    });
    places
        .into_iter()
        .map(|(area, port)| {
            let diffs: Vec<_> = left
                .iter()
                .filter(|diff| diff.area == area && diff.key.port == port && diff.before.is_some())
                .map(|diff| Diff {
                    area,
                    key: diff.key.clone(),
                    before: diff.after.clone(),
                    after: diff.before.clone(),
                })
                .collect();
            let risk = diffs
                .iter()
                .filter_map(|diff| Some(area.risk(diff.field()?, diff.after.as_ref()?)))
                .max()
                .unwrap_or(Risk::Inert);
            Step {
                area,
                port,
                diffs,
                risk,
            }
        })
        .filter(|step| !step.diffs.is_empty())
        .collect()
}

/// Checks values that depend on each other.
fn check_together(step: &Step, settings: &AreaSettings) -> Result<()> {
    let number = |name: &str| {
        let value = step.wants(name).or_else(|| settings.get(step.port, name))?;
        match value {
            Value::String(text) => text.parse().ok(),
            other => other.as_u64(),
        }
    };
    let invalid = |name: &str, why: &str| Error::InvalidValue {
        area: step.area,
        name: name.to_owned(),
        value: number(name).map_or_else(String::new, |number: u64| number.to_string()),
        why: why.to_owned(),
    };
    match step.area {
        Area::Stp => {
            if let (Some(age), Some(delay), Some(hello)) = (
                number("maximumAge"),
                number("forwardDelay"),
                number("helloTime"),
            ) && (age > delay.saturating_sub(1).saturating_mul(2)
                || age < hello.saturating_add(1).saturating_mul(2))
            {
                return Err(invalid(
                    "maximumAge",
                    "it has to be at least 2 * (helloTime + 1), and at most 2 * (forwardDelay - 1)",
                ));
            }
        }
        Area::Lldp => {
            if let (Some(interval), Some(delay)) =
                (number("transmitInterval"), number("transmitDelay"))
                && delay.saturating_mul(4) > interval
            {
                return Err(invalid(
                    "transmitDelay",
                    "it can be a quarter of transmitInterval at most",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// What a person should know about the steps of a plan.
fn notes_about(steps: &[Step]) -> Vec<String> {
    let mut notes = Vec::new();
    let any = |area: Area| steps.iter().any(|step| step.area == area);
    let resets = steps
        .iter()
        .filter(|step| step.reset_port().is_some())
        .count();
    if resets > 0 {
        notes.push(format!(
            "each reset of a link can lose packets for up to 40 seconds. There are {resets}, one after the other"
        ));
    }
    if any(Area::Stp) || any(Area::Rstp) {
        notes.push(
            "Nest units may keep their old paths until the whole Nest network is restarted. See \
             docs/nest-wifi-analysis.md"
                .to_owned(),
        );
    }
    let on = |step: &Step| step.wants("enable") == Some(&Value::Bool(true));
    if steps.iter().any(|step| step.area == Area::Eee && on(step)) {
        notes.push("EEE caused packet loss. See docs/switch-analysis.md".to_owned());
    }
    if steps
        .iter()
        .any(|step| step.area == Area::Loops && on(step))
    {
        notes.push("the mesh is a loop, so loopback detection can turn off its ports".to_owned());
    }
    if steps
        .iter()
        .any(|step| step.wants("telnetEnable") == Some(&Value::Bool(true)))
    {
        notes.push("Telnet sends the password in plain text".to_owned());
    }
    notes
}

/// The settings of a switch at one time, as stored in a file. Secrets are left out.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    /// When the snapshot was taken, in seconds since 1970.
    pub unix_time: u64,
    /// What the configuration calls the switch.
    pub key: String,
    /// The model.
    pub model: Option<String>,
    /// The firmware version.
    pub firmware: Option<String>,
    /// The switch's Ethernet address.
    pub mac: Option<Mac>,
    /// Settings by area and name.
    pub areas: BTreeMap<String, BTreeMap<String, Value>>,
    /// Areas that the switch does not have, or not in its current mode, and why.
    pub missing: BTreeMap<String, String>,
    /// Areas that could not be read, and why.
    pub failed: BTreeMap<String, String>,
}

/// The differences between two snapshots.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Differences {
    /// Values that differ.
    pub settings: Vec<SnapshotDiff>,
    /// Areas that only the first snapshot has, and why the second one does not. Nothing is known about what changed
    /// in these.
    pub only_first: BTreeMap<String, String>,
    /// Areas that only the second snapshot has, and why the first one does not.
    pub only_second: BTreeMap<String, String>,
}

impl Differences {
    /// Whether both snapshots have the same areas with the same values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.settings.is_empty() && self.only_first.is_empty() && self.only_second.is_empty()
    }
}

/// A difference between two snapshots.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SnapshotDiff {
    /// The area.
    pub area: String,
    /// The setting, after its port if it has one.
    pub name: String,
    /// The value in the first snapshot.
    pub before: Option<Value>,
    /// The value in the second snapshot.
    pub after: Option<Value>,
}

impl fmt::Display for SnapshotDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let show = |value: &Option<Value>| match value {
            Some(value) => value.to_string(),
            None => "(absent)".to_owned(),
        };
        write!(
            f,
            "{}.{}: {} -> {}",
            self.area,
            self.name,
            show(&self.before),
            show(&self.after)
        )
    }
}

impl SnapshotDiff {
    /// What has to change to get the second value. `Err` says why that is not possible.
    ///
    /// # Errors
    ///
    /// The reason why the setting cannot be changed back.
    pub fn change(&self) -> Result<Change, &'static str> {
        let area: Area = self
            .area
            .parse()
            .map_err(|_| "this version of the tool does not know the area")?;
        let (port, name) = split_name(area, &self.name);
        let port = port
            .map(|port| port.parse().map_err(|_| "it has no such port"))
            .transpose()?;
        if area.field(name).is_none() {
            return Err("this tool does not change it");
        }
        let value = match &self.after {
            None | Some(Value::Null) => return Err("the file does not have it"),
            Some(_) if self.before.is_none() => return Err("the switch does not have it"),
            Some(Value::String(text)) => text.clone(),
            Some(other) => other.to_string(),
        };
        Ok(Change {
            area,
            port,
            name: name.to_owned(),
            value,
        })
    }
}

impl Snapshot {
    /// What differs between `self` and `after`.
    #[must_use]
    pub fn compare(&self, after: &Self) -> Differences {
        let mut diffs = Vec::new();
        for (area, old) in &self.areas {
            let Some(new) = after.areas.get(area) else {
                continue;
            };
            let known = area.parse::<Area>().ok();
            let names: BTreeSet<_> = old.keys().chain(new.keys()).collect();
            for name in names {
                let (before, now) = (old.get(name), new.get(name));
                let equal = match (before, now, known) {
                    (Some(before), Some(now), Some(area)) => {
                        let (_, name) = split_name(area, name);
                        area.same(name, before, now)
                    }
                    (before, now, _) => before == now,
                };
                if !equal {
                    diffs.push(SnapshotDiff {
                        area: area.clone(),
                        name: name.clone(),
                        before: before.cloned(),
                        after: now.cloned(),
                    });
                }
            }
        }
        // By port number, not by text.
        diffs.sort_by_cached_key(|diff| {
            let port = diff
                .name
                .split('.')
                .next()
                .and_then(|port| port.parse::<PortId>().ok());
            (diff.area.clone(), port, diff.name.clone())
        });
        Differences {
            settings: diffs,
            only_first: self.without(after),
            only_second: after.without(self),
        }
    }

    /// Whether something is not as it was saved, but for what was changed since. What only another version has did not get
    /// lost.
    pub(crate) fn is_lost(&self, now: &Self, changes: Option<&Unsaved>) -> bool {
        let is_other = self.firmware != now.firmware;
        let is_meant = |diff: &SnapshotDiff| {
            is_other && diff.before.is_none() || changes.is_some_and(|it| it.explains(diff))
        };
        let diffs = self.compare(now);
        !diffs.only_first.is_empty()
            || !diffs.only_second.is_empty() && !is_other
            || !diffs.settings.iter().all(is_meant)
    }

    /// The areas that another snapshot does not have, and why.
    fn without(&self, other: &Self) -> BTreeMap<String, String> {
        self.areas
            .keys()
            .filter(|area| !other.areas.contains_key(*area))
            .map(|area| {
                let why = other.failed.get(area).or_else(|| other.missing.get(area));
                let why = why.map_or("it was not read", String::as_str);
                (area.clone(), why.to_owned())
            })
            .collect()
    }
}

/// The port and the name of a setting in a snapshot, where each port has settings of its own.
fn split_name(area: Area, name: &str) -> (Option<&str>, &str) {
    match name.split_once('.') {
        Some((port, name)) if area.has_ports() => (Some(port), name),
        _ => (None, name),
    }
}

impl Switch {
    /// Reads all settings. Areas that cannot be read are listed.
    ///
    /// # Errors
    ///
    /// When the switch cannot be reached, or refuses the password.
    pub async fn snapshot(&mut self) -> Result<Snapshot> {
        let identity = self.identity().await?;
        let mut snapshot = Snapshot {
            unix_time: crate::unix_time(),
            key: identity.key,
            model: identity.model,
            firmware: identity.firmware,
            mac: identity.mac,
            ..Snapshot::default()
        };
        for area in Area::settings() {
            match self.settings(area).await {
                Ok(settings) => {
                    let values = settings
                        .values
                        .into_iter()
                        .map(|(key, value)| (key.to_string(), value))
                        .collect();
                    snapshot.areas.insert(area.to_string(), values);
                }
                Err(error @ Error::Unavailable { .. }) => {
                    snapshot.missing.insert(area.to_string(), error.to_string());
                }
                Err(
                    error @ (Error::Api { .. }
                    | Error::Answer { .. }
                    | Error::Status { .. }
                    | Error::Forbidden { .. }),
                ) => {
                    snapshot.failed.insert(area.to_string(), error.to_string());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn changes_are_parsed() {
        let changes = Change::parse("rstp.1-2", &["pathCost=1", "edgePortConf=Yes"]).unwrap();
        let shown: Vec<_> = changes
            .iter()
            .map(|change| {
                format!(
                    "{}.{:?}.{}={}",
                    change.area, change.port, change.name, change.value
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                "rstp.Some(Physical(1)).pathCost=1",
                "rstp.Some(Physical(1)).edgePortConf=Yes",
                "rstp.Some(Physical(2)).pathCost=1",
                "rstp.Some(Physical(2)).edgePortConf=Yes",
            ]
        );
        assert_eq!(
            Change::parse("system", &["systemContact=a=b"]).unwrap(),
            [Change::new(Area::System, "systemContact", "a=b")]
        );
        for (target, assignment) in [
            ("nothing", "a=b"),
            ("ports.x", "enable=off"),
            ("ports.", "enable=off"),
            ("stp", "priority"),
        ] {
            assert!(Change::parse(target, &[assignment]).is_err(), "{target}");
        }
    }

    #[test]
    fn impossible_changes_are_found_offline() {
        let port = Some(PortId::Physical(1));
        let check = |area, port, name: &str, value: &str| {
            let change = Change {
                area,
                port,
                name: name.to_owned(),
                value: value.to_owned(),
            };
            change.check().map(drop)
        };
        assert!(check(Area::Stp, None, "priority", "4096").is_ok());
        assert!(matches!(
            check(Area::Stp, None, "priority", "1"),
            Err(Error::InvalidValue { .. })
        ));
        assert!(matches!(
            check(Area::Stp, None, "prio", "4096"),
            Err(Error::NoSuchSetting { .. })
        ));
        assert!(matches!(
            check(Area::Stp, port, "priority", "4096"),
            Err(Error::Ports { needed: false, .. })
        ));
        assert!(matches!(
            check(Area::Eee, None, "enable", "off"),
            Err(Error::Ports { needed: true, .. })
        ));
        for area in [
            Area::Web,
            Area::Vlans,
            Area::Management,
            Area::Lag,
            Area::Status,
        ] {
            assert!(
                matches!(
                    check(area, None, "enable", "off"),
                    Err(Error::NotSettable { .. })
                ),
                "{area}"
            );
        }
        assert!(check(Area::DhcpSnooping, None, "enable", "on").is_err());
    }

    #[test]
    fn values_that_depend_on_each_other_are_checked() {
        let stp = AreaSettings::new(
            Area::Stp,
            &json!({"globalStpSettings": {"forwardDelay": 15, "maximumAge": 20, "helloTime": 2}}),
        );
        let step = |area, name: &str, value: u64| Step {
            area,
            port: None,
            diffs: vec![Diff {
                area,
                key: Key::new(None, name),
                before: None,
                after: Some(value.into()),
            }],
            risk: Risk::Topology,
        };
        assert!(check_together(&step(Area::Stp, "forwardDelay", 11), &stp).is_ok());
        assert!(check_together(&step(Area::Stp, "forwardDelay", 10), &stp).is_err());
        assert!(check_together(&step(Area::Stp, "maximumAge", 6), &stp).is_ok());
        assert!(check_together(&step(Area::Stp, "maximumAge", 29), &stp).is_err());
        let lldp = AreaSettings::new(
            Area::Lldp,
            &json!({"transmitInterval": "30", "transmitDelay": 2}),
        );
        assert!(check_together(&step(Area::Lldp, "transmitDelay", 7), &lldp).is_ok());
        assert!(check_together(&step(Area::Lldp, "transmitDelay", 8), &lldp).is_err());
    }

    #[test]
    fn snapshots_survive_a_file_and_show_differences() {
        let mut snapshot = Snapshot {
            key: "switch".to_owned(),
            mac: Some(Mac::new([2, 0, 0, 0, 0, 1])),
            ..Snapshot::default()
        };
        for port in [2, 10] {
            let areas = snapshot.areas.entry("eee".to_owned()).or_default();
            areas.insert(format!("{port}.enable"), json!(false));
        }
        let text = serde_json::to_string(&snapshot).unwrap();
        let mut other: Snapshot = serde_json::from_str(&text).unwrap();
        assert_eq!(snapshot, other);
        assert!(snapshot.compare(&other).is_empty());
        let eee = other.areas.get_mut("eee").unwrap();
        eee.insert("10.enable".to_owned(), json!(true));
        eee.insert("2.enable".to_owned(), json!(true));
        let diffs: Vec<_> = snapshot
            .compare(&other)
            .settings
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            diffs,
            [
                "eee.2.enable: false -> true",
                "eee.10.enable: false -> true"
            ]
        );
        // Files of other versions.
        assert_eq!(
            serde_json::from_str::<Snapshot>("{}").unwrap(),
            Snapshot::default()
        );
    }

    #[test]
    fn areas_that_only_one_snapshot_has_are_told() {
        let with = |areas: &[&str], missing: &[&str], failed: &[&str]| {
            let because = |names: &[&str], why: &str| {
                names
                    .iter()
                    .map(|name| ((*name).to_owned(), why.to_owned()))
                    .collect()
            };
            Snapshot {
                areas: areas
                    .iter()
                    .map(|area| ((*area).to_owned(), BTreeMap::new()))
                    .collect(),
                missing: because(missing, "not in this mode"),
                failed: because(failed, "an odd answer"),
                ..Snapshot::default()
            }
        };
        let first = with(&["stp", "rstp", "lag", "future"], &["cist"], &[]);
        let second = with(&["stp", "cist"], &["rstp"], &["lag"]);
        let diffs = first.compare(&second);
        assert!(diffs.settings.is_empty() && !diffs.is_empty());
        let shown: Vec<_> = diffs
            .only_first
            .iter()
            .map(|(area, why)| format!("{area}: {why}"))
            .collect();
        assert_eq!(
            shown,
            [
                "future: it was not read",
                "lag: an odd answer",
                "rstp: not in this mode"
            ]
        );
        assert_eq!(
            diffs.only_second.keys().collect::<Vec<_>>(),
            ["cist"],
            "{diffs:?}"
        );
        assert!(second.compare(&second.clone()).is_empty());
    }

    /// Other firmware can have more settings, and this tool changes some.
    #[test]
    fn settings_that_got_lost_are_told_from_others() {
        let with = |firmware: &str, areas: Value| Snapshot {
            firmware: Some(firmware.to_owned()),
            areas: serde_json::from_value(areas).unwrap(),
            ..Snapshot::default()
        };
        let saved = with("v1", json!({"system": {"a": "x"}}));
        let mut changes = Unsaved::default();
        let (old, new) = (Some(json!("x")), Some(json!("y")));
        changes.settings.insert("system.a".to_owned(), (old, new));
        for (now, same, other) in [
            (json!({"system": {"a": "x"}}), false, false),
            (json!({"system": {"a": "x", "b": "x"}}), true, false),
            (json!({"system": {"a": "x"}, "new": {}}), true, false),
            (json!({"system": {"a": "y", "b": "x"}}), true, true),
            (json!({"system": {"b": "x"}}), true, true),
            (json!({"new": {}}), true, true),
        ] {
            let is_lost = |version, changes| saved.is_lost(&with(version, now.clone()), changes);
            assert_eq!(is_lost("v1", None), same, "{now}");
            assert_eq!(is_lost("v2", None), other, "{now}");
            // What this tool changed is meant, if it is that.
            let is_meant = now["system"]["a"] == "y";
            assert_eq!(is_lost("v2", Some(&changes)), other && !is_meant, "{now}");
        }
    }

    #[test]
    fn texts_of_digits_differ_in_snapshots() {
        let with = |value: Value| Snapshot {
            areas: [(
                "ports".to_owned(),
                [("1.description".to_owned(), value)].into(),
            )]
            .into(),
            ..Snapshot::default()
        };
        assert_eq!(
            with(json!("01")).compare(&with(json!("1"))).settings.len(),
            1
        );
        assert!(with(json!("01")).compare(&with(json!("01"))).is_empty());
    }

    #[test]
    fn steps_are_undone_backwards_and_strangers_first() {
        let diff = |area, port: u8, name: &str| Diff {
            area,
            key: Key::new(Some(PortId::Physical(port)), name),
            before: Some(json!(false)),
            after: Some(json!(true)),
        };
        let step = |port: u8| Step {
            area: Area::Eee,
            port: Some(PortId::Physical(port)),
            diffs: vec![diff(Area::Eee, port, "enable")],
            risk: Risk::LinkReset,
        };
        let plan = Plan {
            switch: Identity {
                key: "switch".to_owned(),
                route: String::new(),
                model: None,
                name: None,
                mac: None,
                firmware: None,
            },
            steps: vec![step(2), step(1)],
            risk: Risk::LinkReset,
            notes: Vec::new(),
            before: BTreeMap::new(),
            finishes: false,
        };
        let left = [
            diff(Area::Eee, 1, "enable"),
            diff(Area::Eee, 2, "enable"),
            diff(Area::Ports, 4, "enable"),
        ];
        let back: Vec<_> = steps_back(&plan, &left).iter().map(Step::target).collect();
        assert_eq!(back, ["ports.4", "eee.1", "eee.2"]);
        let first = &steps_back(&plan, &left)[0];
        assert_eq!(first.wants("enable"), Some(&json!(false)));
    }

    #[test]
    fn devices_that_are_back_are_recognized() {
        let nest = Mac::new([0xb8, 0x7b, 0xd4, 0, 0, 1]);
        let other = Mac::new([2, 0, 0, 0, 0, 1]);
        let with = |macs: &[Mac]| Presence {
            up: true,
            macs: macs.to_vec(),
        };
        assert!(with(&[]).is_back(&with(&[])));
        assert!(with(&[other]).is_back(&with(&[other])));
        assert!(!with(&[other]).is_back(&with(&[nest])));
        // That a guest of the Nest unit is there does not mean that the unit is.
        assert!(!with(&[nest, other]).is_back(&with(&[other])));
        assert!(with(&[nest, other]).is_back(&with(&[nest])));
    }

    #[test]
    fn snapshots_tell_what_can_be_restored() {
        let diff = |area: &str, name: &str, before: Value, after: Option<Value>| SnapshotDiff {
            area: area.to_owned(),
            name: name.to_owned(),
            before: Some(before),
            after,
        };
        assert_eq!(
            diff("eee", "3.enable", json!(true), Some(json!(false))).change(),
            Ok(Change::of_port(
                Area::Eee,
                PortId::Physical(3),
                "enable",
                "false"
            ))
        );
        assert_eq!(
            diff("stp", "priority", json!(8192), Some(json!(4096))).change(),
            Ok(Change::new(Area::Stp, "priority", "4096"))
        );
        for diff in [
            diff("future", "x", json!(1), Some(json!(2))),
            diff("vlans", "1.vlanName", json!("a"), Some(json!("b"))),
            diff("ports", "3.mtu", json!(1), Some(json!(2))),
            diff("ports", "x.enable", json!(true), Some(json!(false))),
            diff("ports", "3.enable", json!(true), None),
        ] {
            assert!(diff.change().is_err(), "{diff}");
        }
    }

    #[tokio::test]
    async fn stopping_can_be_asked_about_again() {
        let mut stop = Stop::new(std::future::ready(()));
        assert!(stop.is_now().await);
        assert!(stop.is_now().await);
        stop.wait().await;
        let mut never = Stop::new(std::future::pending());
        assert!(!never.is_now().await);
        assert!(!never.during(std::time::Duration::from_millis(1)).await);
    }
}
