//! What the switch can do besides having settings: tests, restarts, and changes of its password and address.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::net::TcpSocket;
use tokio::time::{Instant, sleep, timeout};

use crate::api::{Job, NewAddress, Request};
use crate::area::Area;
use crate::client::{JobResult, Login, Password, Switch};
use crate::error::{Aftermath, Error, Result};
use crate::firmware::{OtherStart, PartitionId};
use crate::json::Lenient;
use crate::port::PortId;
use crate::settings::{AreaSettings, Diff};

/// How far, in seconds, the switch's uptime can be ahead of this computer's clock after a restart.
const UPTIME_TOLERANCE: u64 = 5;

/// How long a free address is asked whether somebody has it.
const ADDRESS_PROBE: Duration = Duration::from_secs(2);

/// The summary of a ping by the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PingSummary {
    /// Packets sent.
    pub sent: u32,
    /// Answers received.
    pub received: u32,
}

impl PingSummary {
    /// Reads the output of a ping.
    #[must_use]
    pub fn parse(output: &str) -> Option<Self> {
        let number = |after: &str| -> Option<u32> {
            let text = output.lines().find(|line| line.contains(after))?;
            let before = text.split(after).next()?;
            before
                .split([' ', ','])
                .rfind(|word| !word.is_empty())?
                .parse()
                .ok()
        };
        Some(Self {
            sent: number("Packets Transmitted")?,
            received: number("Packets Received")?,
        })
    }
}

/// One pair of wires of a cable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pair {
    /// Its name, from A to D.
    pub name: &'static str,
    /// `OK`, or what is wrong.
    pub status: Option<String>,
    /// How far it is to the end, or to the fault, in meters. Only known for links of 1 Gbps and more.
    pub meters: Option<u64>,
}

/// The result of a cable test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CableTest {
    /// The port.
    pub port: PortId,
    /// The four pairs of wires.
    pub pairs: Vec<Pair>,
}

impl CableTest {
    fn parse(port: PortId, value: &Value) -> Option<Self> {
        let result = value.get("CableDiagResult")?;
        let pairs = [
            ("A", "pairA"),
            ("B", "pairB"),
            ("C", "pairC"),
            ("D", "pairD"),
        ];
        let pairs: Vec<_> = pairs
            .into_iter()
            .filter_map(|(name, key)| {
                let pair = result.get(key)?;
                Some(Pair {
                    name,
                    status: pair.text("status"),
                    meters: pair.number("length").filter(|meters| *meters > 0),
                })
            })
            .collect();
        (!pairs.is_empty()).then_some(Self { port, pairs })
    }
}

/// A new address for the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AddressChange {
    /// The address.
    pub ip: Ipv4Addr,
    /// The length of the network's prefix.
    pub prefix: u8,
    /// The router. `None` keeps the one that there is.
    pub gateway: Option<Ipv4Addr>,
}

impl AddressChange {
    fn mask(&self) -> Ipv4Addr {
        netmask(self.prefix)
    }

    fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.mask());
        u32::from(ip) & mask == u32::from(self.ip) & mask
    }
}

fn netmask(prefix: u8) -> Ipv4Addr {
    let bits = u32::MAX
        .checked_shl(32 - u32::from(prefix.min(32)))
        .unwrap_or(0);
    Ipv4Addr::from(bits)
}

/// The rules for passwords, as far as the switch's web page tells.
///
/// # Errors
///
/// What is wrong with the password. Does not quote it.
pub fn check_password(password: &str) -> Result<(), &'static str> {
    const SPECIAL: &str = "~`!#_={}:;<,>()^|.$*[]/-";
    if !(4..=32).contains(&password.len()) {
        return Err("a password has 4 to 32 characters");
    }
    if !password
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || SPECIAL.contains(c))
    {
        return Err("a password can have letters, digits, and ~`!#_={}:;<,>()^|.$*[]/-");
    }
    if ["admin", "password"].contains(&password) {
        return Err("the switch does not allow its default passwords");
    }
    Ok(())
}

/// Checks the name or address of something to ping.
fn check_host(host: &str) -> Result<()> {
    let label = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if host.len() <= 253 && host.contains('.') && host.split('.').all(label) {
        Ok(())
    } else {
        Err(Error::Invalid {
            what: format!("{host:?} is neither an IPv4 address nor a full name"),
        })
    }
}

impl Switch {
    /// Has the switch ping a host. It may only reach devices in its own VLAN.
    ///
    /// # Errors
    ///
    /// When the switch refuses, or cannot be reached. No answers are not an error.
    pub async fn ping(&mut self, host: &str) -> Result<String> {
        check_host(host)?;
        self.diagnose(Request::ping(host, 4, 56)).await
    }

    /// Has the switch find the route to a host.
    ///
    /// # Errors
    ///
    /// When the switch refuses, or cannot be reached.
    pub async fn trace(&mut self, host: &str) -> Result<String> {
        check_host(host)?;
        self.diagnose(Request::trace(host, 15)).await
    }

    async fn diagnose(&mut self, request: Request) -> Result<String> {
        // Nothing is asked of a switch that is being written, so it has to be known which one this is.
        self.identity().await?;
        let answer = self.send(&request).await?;
        let output = answer.text("ret").ok_or_else(|| Error::Answer {
            what: request.what,
            why: "it has no output".to_owned(),
        })?;
        Ok(output.replace(';', "\n"))
    }

    /// Checks whether the cable at a port can be tested. Only reads.
    ///
    /// # Errors
    ///
    /// When it cannot, or when this computer would be cut off and `own_port` does not allow that.
    pub async fn check_cable_test(&mut self, port: PortId, own_port: bool) -> Result<u8> {
        self.recognize().await?;
        let invalid = |what: String| Error::Invalid { what };
        let system = self.system().await?;
        let number = port
            .physical()
            .filter(|number| system.ports.is_none_or(|ports| u64::from(*number) <= ports))
            .ok_or_else(|| invalid(format!("there is no cable at port {port}")))?;
        if system.is_fiber(port) == Some(true) {
            return Err(invalid(format!("port {port} is for fiber")));
        }
        let ports = self.ports().await?;
        let link = ports.iter().find(|status| status.port == port);
        if link
            .and_then(|status| status.mbps)
            .is_some_and(|mbps| mbps <= 100)
        {
            return Err(invalid(format!(
                "port {port} has a link of 100 Mbps or less, which this model cannot test"
            )));
        }
        let why = match self.own_port().await? {
            Some(own) if own == port => {
                format!("this computer reaches the switch through port {own}")
            }
            Some(_) => return Ok(number),
            None => {
                "it is not known which port this computer reaches the switch through".to_owned()
            }
        };
        if own_port {
            Ok(number)
        } else {
            Err(Error::OwnPort { why })
        }
    }

    /// Tests the cable at a port.
    ///
    /// **This can crash the switch.** The only time that it was tried on a real one, at a port without a cable and with
    /// firmware v1.00.16, the switch restarted about half a minute later.
    ///
    /// # Errors
    ///
    /// When the cable cannot be tested, or when the switch restarts. When it must not be restarted now.
    pub async fn cable_test(&mut self, port: PortId, own_port: bool) -> Result<CableTest> {
        let _lock = self.begin_writing().await?;
        self.check_next_start().await?;
        let number = self.check_cable_test(port, own_port).await?;
        let uptime = self.system().await?.uptime_s;
        let request = Request::cable_test(number);
        match self.run_cable_test(port, &request).await {
            Err(error) if !error.is_about_login() => {
                Err(match self.uptime_went_back(uptime).await {
                    true => Error::Restarted { what: request.what },
                    false => error,
                })
            }
            result => result,
        }
    }

    /// Whether the switch restarted since it had an uptime. Waits for one that is still doing so.
    async fn uptime_went_back(&mut self, before: Option<u64>) -> bool {
        let deadline = Instant::now() + self.timing().patience;
        loop {
            match self.system().await {
                Ok(system) => {
                    let mut both = before.zip(system.uptime_s).into_iter();
                    return both.any(|(before, now)| now < before);
                }
                Err(error) if error.is_temporary() && Instant::now() < deadline => {
                    sleep(self.timing().restart_poll).await;
                }
                Err(_) => return false,
            }
        }
    }

    async fn run_cable_test(&mut self, port: PortId, request: &Request) -> Result<CableTest> {
        let answer = self.send(request).await?;
        let limit = self.timing().cable_test_limit;
        let result = self
            .wait_for_job(&request.what, &answer, Job::ErrorsAreFinal, limit)
            .await?;
        let result = match result {
            JobResult::Done(result) => result,
            // Without a file, the result may be in the answer.
            JobResult::Open => answer,
        };
        CableTest::parse(port, &result).ok_or_else(|| Error::TimedOut {
            what: request.what.clone(),
            seconds: limit.as_secs(),
        })
    }

    /// Clears the counters of ports, which nobody can bring back.
    ///
    /// # Errors
    ///
    /// When this is another switch than before, or when a counter is not cleared.
    pub async fn clear_counters(&mut self, ports: &BTreeSet<PortId>) -> Result<()> {
        let _lock = self.begin_writing().await?;
        let before = self.counters().await?;
        for port in ports {
            if !before.iter().any(|counters| counters.port == *port) {
                return Err(Error::NoSuchPort {
                    area: Area::Counters,
                    port: *port,
                    known: before.iter().map(|counters| counters.port).collect(),
                });
            }
        }
        for port in ports {
            self.send(&Request::clear_counters(*port)).await?;
        }
        let after = self.counters().await?;
        for old in before
            .iter()
            .filter(|counters| ports.contains(&counters.port))
        {
            let cleared = after
                .iter()
                .find(|new| new.port == old.port)
                .is_some_and(|new| {
                    let frames = |octets: Option<u64>| octets.unwrap_or_default();
                    frames(old.rx.octets) == 0 && frames(old.tx.octets) == 0
                        || frames(new.rx.octets) < frames(old.rx.octets)
                        || frames(new.tx.octets) < frames(old.tx.octets)
                });
            if !cleared {
                return Err(Error::Invalid {
                    what: format!("the switch did not clear the counters of port {}", old.port),
                });
            }
        }
        Ok(())
    }

    /// Restarts the switch, and waits until it is back. Returns how long that took.
    ///
    /// All devices at its ports are cut off for a minute or two. Settings that were not saved to flash are lost.
    ///
    /// # Errors
    ///
    /// When this is another switch than before, when it refuses, or when it does not come back in time. When firmware is
    /// being written, and when the switch would start from a partition that was not written well. [`Error::NotChecked`] means
    /// that it was to start another version, and may have come up with another address and password, or does not know what it is
    /// asked.
    pub async fn restart(&mut self, mut progress: impl FnMut(&str)) -> Result<Duration> {
        let _lock = self.begin_writing().await?;
        let other_firmware = self.check_next_start().await?;
        // What is active before and after a restart is what started. One that does not tell can be restarted nevertheless.
        let partitions = self.partitions().await.ok();
        let active = partitions.as_ref().and_then(|now| now.active);
        let system = self.system().await?;
        let before = Before {
            active,
            uptime: system.uptime_s,
            other: partitions.and_then(|now| OtherStart::next(system.firmware.as_deref(), &now)),
            limit: match other_firmware {
                true => self.timing().first_start_limit,
                false => self.timing().restart_limit,
            },
        };
        progress(&format!("restarting {}", self.identity().await?));
        let start = Instant::now();
        match self.send(&Request::restart()).await {
            Ok(_) => progress("the switch took the request"),
            Err(failure)
                if !failure.sent
                    || matches!(failure.error, Error::Api { .. } | Error::Forbidden { .. }) =>
            {
                return Err(failure.error);
            }
            // It may have gone down before it answered.
            Err(failure) => {
                progress(&format!("the answer got lost: {}", failure.error.chain()));
            }
        }
        self.drop_session();
        match self.wait_until_back(&before, start, &mut progress).await {
            Err(error @ Error::TimedOut { .. }) => Err(self.explain_timeout(&before, error).await),
            Err(error) => Err(match before.other {
                Some(other) => other.explain(error),
                None => error,
            }),
            back => back,
        }
    }

    /// Says what may be so with a switch of which no restart was seen. Not if it is there, and did not.
    async fn explain_timeout(&mut self, before: &Before, error: Error) -> Error {
        let Some(other) = before.other else {
            return error;
        };
        if !self.answers().await {
            return other.explain(error);
        }
        match self.system().await {
            Ok(_) => error,
            Err(silence) => other.explain_silence(silence, None),
        }
    }

    /// Waits until the switch restarted. Returns how long that took.
    async fn wait_until_back(
        &mut self,
        before: &Before,
        start: Instant,
        progress: &mut dyn FnMut(&str),
    ) -> Result<Duration> {
        let mut seen_down = false;
        // Nobody should have to wait for the end to learn what else can be so.
        let mut other = before.other;
        while start.elapsed() < before.limit {
            sleep(self.timing().restart_poll).await;
            if !self.answers().await {
                if start.elapsed() > self.timing().restart_limit
                    && let Some(other) = other.take()
                {
                    progress(&other.absence());
                }
                if !seen_down {
                    progress("the switch went down");
                }
                seen_down = true;
                continue;
            }
            let now = match self.system().await {
                Ok(system) => system.uptime_s,
                Err(error) if error.is_about_login() => return Err(error),
                Err(error) => {
                    if start.elapsed() > self.timing().restart_limit
                        && matches!(error, Error::Unavailable { .. })
                        && let Some(other) = other.take()
                    {
                        progress(&other.silence(None));
                    }
                    continue;
                }
            };
            if has_restarted(before.uptime, now, start.elapsed(), seen_down) {
                if let Some(store) = self.store() {
                    // It did restart, whether that can be remembered or not.
                    store
                        .update(|memory| {
                            memory.unsaved = None;
                            memory.unfinished = None;
                            memory.save_in_doubt = None;
                        })
                        .ok();
                }
                let took = start.elapsed();
                // Only the uptime is certain. If it cannot be noted, nothing can be installed until the next restart.
                self.note_start(before.active, now.is_some()).await.ok();
                return Ok(took);
            }
        }
        Err(Error::TimedOut {
            what: "the restart".to_owned(),
            seconds: before.limit.as_secs(),
        })
    }

    /// Changes the password of the configured user, and checks that the new one works. Not saved to flash.
    ///
    /// # Errors
    ///
    /// When the password is not changed, or may have been changed and could not be checked. Both passwords are
    /// needed then.
    pub async fn change_password(&mut self, new: &Password) -> Result<()> {
        check_password(new.expose()).map_err(|why| Error::Invalid {
            what: why.to_owned(),
        })?;
        let _lock = self.begin_writing().await?;
        let login = self.login().cloned().ok_or(Error::PasswordNeeded)?;
        let accounts = self.read_value(Area::Accounts).await?;
        let role = accounts
            .as_array()
            .and_then(|accounts| {
                let mine =
                    |account: &&Value| account.text("userName").as_ref() == Some(&login.user);
                accounts.iter().find(mine)?.text("privilegeType")
            })
            .ok_or_else(|| Error::Answer {
                what: Area::Accounts.to_string(),
                why: "it does not have the configured user".to_owned(),
            })?;
        // Not sent again when the session ended, as that can be because the switch took it.
        let sent = match self
            .send(&Request::password(&login.user, new.expose(), &role))
            .await
        {
            Err(failure) if !failure.sent => return Err(failure.error),
            other => other.map_err(|failure| failure.error),
        };
        let changed = Login {
            user: login.user.clone(),
            password: new.clone(),
        };
        // A login of its own, as the session that made the change proves nothing.
        let checked = match self.sibling(self.route().clone(), Some(changed.clone())) {
            Ok(mut other) => other.check_login().await,
            Err(error) => Err(error),
        };
        match (checked, sent) {
            (Ok(()), _) => {
                self.set_login(changed);
                // It did change, whether that can be remembered or not.
                self.note_unsaved(|unsaved| {
                    unsaved.others.insert("the password".to_owned());
                })
                .ok();
                Ok(())
            }
            // Wrong passwords lock logins, so this is the only other try.
            (Err(Error::PasswordRejected { .. } | Error::LoginRefused { .. }), sent) => {
                let old = match self.sibling(self.route().clone(), Some(login)) {
                    Ok(mut other) => other.check_login().await,
                    Err(error) => Err(error),
                };
                match old {
                    Ok(()) => Err(match sent {
                        Err(Error::Api { what, code, message }) => Error::Rejected {
                            what,
                            code,
                            message,
                            outcome: Aftermath::Unchanged,
                        },
                        _ => Error::Invalid {
                            what: "the switch did not change the password. The old one still works"
                                .to_owned(),
                        },
                    }),
                    Err(error) => Err(Error::NotChecked {
                        what: "neither the old nor the new password works. Keep both, and wait five minutes"
                            .to_owned(),
                        source: Box::new(error),
                    }),
                }
            }
            (Err(error), _) => Err(Error::NotChecked {
                what: "the password may have been changed, but the new one could not be checked. Keep both"
                    .to_owned(),
                source: Box::new(error),
            }),
        }
    }

    /// Finds out what a change of the address would do. Only reads.
    ///
    /// # Errors
    ///
    /// When the change is not possible, or would make the switch unreachable.
    pub async fn plan_address(&mut self, change: &AddressChange) -> Result<Vec<Diff>> {
        self.check_address(change)?;
        self.recognize().await?;
        let before = self.settings(Area::Management).await?;
        let wanted = [
            ("configuration", "static".to_owned()),
            ("IP", change.ip.to_string()),
            ("submask", change.mask().to_string()),
        ]
        .into_iter()
        .chain(
            change
                .gateway
                .map(|gateway| ("defaultGateway", gateway.to_string())),
        );
        Ok(wanted
            .filter_map(|(name, value)| {
                let old = before.get(None, name);
                let value = Value::from(value);
                (old != Some(&value)).then(|| Diff {
                    area: Area::Management,
                    key: crate::settings::Key::new(None, name),
                    before: old.cloned(),
                    after: Some(value),
                })
            })
            .collect())
    }

    /// Checks what can be checked about a new address without the switch.
    fn check_address(&self, change: &AddressChange) -> Result<()> {
        let invalid = |what: String| Err(Error::Invalid { what });
        let Some((local, _)) = self.route().local() else {
            return invalid(
                "the address of the network adapter is not known, so it cannot be told whether the switch \
                 would still be reachable"
                    .to_owned(),
            );
        };
        // Also refuses addresses that are not local.
        crate::route::Route::new(&change.ip.to_string())?;
        if !(8..=30).contains(&change.prefix) {
            return invalid(format!("/{} is not a usable network", change.prefix));
        }
        let mask = u32::from(change.mask());
        let host = u32::from(change.ip) & !mask;
        if host == 0 || host == !mask {
            return invalid(format!("{} is not the address of a device", change.ip));
        }
        if !change.contains(local) {
            return invalid(format!(
                "this computer's address {local} is not in the network of {}/{}, so the switch would not be \
                 reachable",
                change.ip, change.prefix
            ));
        }
        if change.ip == local {
            return invalid(format!("{local} is this computer's address"));
        }
        if change
            .gateway
            .is_some_and(|gateway| !change.contains(gateway))
        {
            return invalid("the router is not in the network".to_owned());
        }
        Ok(())
    }

    /// Changes the switch's address, and checks that it is reachable there. Not saved to flash.
    ///
    /// Returns a client for the new address.
    ///
    /// # Errors
    ///
    /// When the address is not changed, or may have been changed and could not be checked.
    pub async fn change_address(
        &mut self,
        change: &AddressChange,
        mut progress: impl FnMut(&str),
    ) -> Result<Self> {
        // Nothing is asked about what is not possible anyway.
        self.check_address(change)?;
        let _lock = self.begin_writing().await?;
        let diffs = self.plan_address(change).await?;
        if change.ip != self.route().ip() && self.is_taken(change.ip).await {
            return Err(Error::Invalid {
                what: format!("another device has the address {}", change.ip),
            });
        }
        let before = self.settings(Area::Management).await?;
        let request = Request::address(&new_address(change, &before)?);
        progress("changing the address");
        // The switch may move before it answers.
        let sent = match self.send(&request).await {
            Err(failure) if !failure.sent => return Err(failure.error),
            // A refusal can leave part of a change behind, as elsewhere.
            Err(failure)
                if matches!(failure.error, Error::Api { .. } | Error::Forbidden { .. }) =>
            {
                return Err(self.refused_address(failure.error, &before).await);
            }
            other => other.map_err(|failure| failure.error),
        };
        // It has to have the same Ethernet address there.
        let mut other = self.sibling(self.route().moved_to(change.ip), self.login().cloned())?;
        progress(&format!("looking for the switch at {}", change.ip));
        let deadline = Instant::now() + self.timing().move_limit;
        let failure = loop {
            // By its Ethernet address, as another device could answer there.
            match other.recognize().await {
                Ok(_) => break None,
                Err(error) if error.is_temporary() && Instant::now() < deadline => {
                    sleep(self.timing().restart_poll).await;
                }
                Err(error) => break Some(error),
            }
        };
        let Some(failure) = failure else {
            return match other.read_back_address(&diffs).await {
                Ok((wrong, _)) if wrong.is_empty() => {
                    self.note_unsaved(|unsaved| diffs.iter().for_each(|diff| unsaved.add(diff)))
                        .ok();
                    Ok(other)
                }
                Ok((wrong, now)) => {
                    let left = before.diff(&now);
                    self.note_unsaved(|unsaved| left.iter().for_each(|diff| unsaved.add(diff)))
                        .ok();
                    let outcome = if left.is_empty() {
                        Aftermath::Unchanged
                    } else {
                        Aftermath::LeftChanged(left)
                    };
                    Err(match sent {
                        Ok(_) => Error::NotApplied { wrong, outcome },
                        Err(error) => error.with_aftermath(outcome),
                    })
                }
                Err(error) => {
                    self.note_unsaved(|unsaved| diffs.iter().for_each(|diff| unsaved.add(diff)))
                        .ok();
                    Err(Error::NotChecked {
                        what: format!(
                            "the switch answers at {}, but its settings could not be read there",
                            change.ip
                        ),
                        source: Box::new(error),
                    })
                }
            };
        };
        // Perhaps it is still where it was.
        self.drop_session();
        match self.recognize().await {
            Ok(_) => Err(self
                .refused_address(sent.err().unwrap_or(failure), &before)
                .await),
            Err(_) => {
                self.note_unsaved(|unsaved| diffs.iter().for_each(|diff| unsaved.add(diff)))
                    .ok();
                Err(Error::NotChecked {
                    what: format!(
                        "the switch answers neither at {} nor at {}. A power cycle of the switch brings the old \
                         address back",
                        self.route().ip(),
                        change.ip
                    ),
                    source: Box::new(failure),
                })
            }
        }
    }

    /// Reads the settings of the address until they are the wanted ones. Returns what is still wrong, with the wanted
    /// value in `before`, and what the settings are.
    async fn read_back_address(&mut self, wanted: &[Diff]) -> Result<(Vec<Diff>, AreaSettings)> {
        let wanted = wanted
            .iter()
            .filter_map(|diff| Some((diff.key.name.clone(), diff.after.clone()?)))
            .collect();
        self.read_back(Area::Management, None, &wanted).await
    }

    /// What to say when the switch did not take a new address.
    async fn refused_address(&mut self, error: Error, before: &AreaSettings) -> Error {
        let outcome = match self.settings(Area::Management).await {
            Ok(now) => {
                let left = before.diff(&now);
                if left.is_empty() {
                    Aftermath::Unchanged
                } else {
                    Aftermath::LeftChanged(left)
                }
            }
            Err(error) => Aftermath::Unknown(error.chain()),
        };
        match error {
            Error::Api {
                what,
                code,
                message,
            } => Error::Rejected {
                what,
                code,
                message,
                outcome,
            },
            error => error.with_aftermath(outcome),
        }
    }

    /// Whether a device has an address. Devices that ignore this computer are not noticed.
    async fn is_taken(&self, ip: Ipv4Addr) -> bool {
        let address = std::net::SocketAddr::new(ip.into(), self.route().address().port());
        let connect = async {
            let socket = TcpSocket::new_v4()?;
            #[cfg(target_os = "linux")]
            if let Some(interface) = self.route().interface() {
                socket.bind_device(Some(interface.as_bytes()))?;
            }
            socket.connect(address).await
        };
        match timeout(ADDRESS_PROBE, connect).await {
            Ok(Ok(_)) => true,
            // Somebody is there to refuse. Not so for loopback addresses, which all belong to this computer.
            Ok(Err(error)) => {
                error.kind() == std::io::ErrorKind::ConnectionRefused && !ip.is_loopback()
            }
            Err(_) => false,
        }
    }
}

/// What is known before a restart.
struct Before {
    /// The partition for it.
    active: Option<PartitionId>,
    uptime: Option<u64>,
    /// What starts, if it is not what runs.
    other: Option<OtherStart>,
    /// How long it can take.
    limit: Duration,
}

/// Whether a switch restarted that was up for `before` seconds, and is up for `now` seconds after `elapsed`.
fn has_restarted(
    before: Option<u64>,
    now: Option<u64>,
    elapsed: Duration,
    seen_down: bool,
) -> bool {
    match (before, now) {
        // Also noticed when it was down between two looks.
        (Some(before), Some(now)) if now < before => true,
        // It may have restarted just before as well, so that the uptime has nothing to fall from.
        (_, Some(now)) => seen_down && now <= elapsed.as_secs() + UPTIME_TOLERANCE,
        (_, None) => seen_down,
    }
}

/// The new address together with what the switch wants to have along with it.
fn new_address(change: &AddressChange, before: &AreaSettings) -> Result<NewAddress> {
    let text = |name: &str| {
        before
            .get(None, name)
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let vlan = before
        .get(None, "vlanID")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Answer {
            what: Area::Management.to_string(),
            why: "it has no vlanID, which is needed to change it".to_owned(),
        })?;
    let dns = |name: &str| match text(name) {
        "" => "0.0.0.0".to_owned(),
        address => address.to_owned(),
    };
    Ok(NewAddress {
        vlan,
        ip: change.ip,
        mask: change.mask(),
        gateway: change
            .gateway
            .or_else(|| text("defaultGateway").parse().ok())
            .filter(|gateway| !gateway.is_unspecified()),
        dns1: dns("dns1IP"),
        dns2: dns("dns2IP"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pings_are_summarized() {
        let output = "ping 192.0.2.1 : \n\nReply Received From :192.0.2.1, TimeTaken : 10 msecs\n\n \
                      192.0.2.1 Ping Statistics\n4 Packets Transmitted, 3 Packets Received, 25% Packets Loss\n";
        assert_eq!(
            PingSummary::parse(output),
            Some(PingSummary {
                sent: 4,
                received: 3
            })
        );
        assert_eq!(PingSummary::parse(""), None);
        assert_eq!(PingSummary::parse("Packets Transmitted"), None);
    }

    #[test]
    fn restarts_are_told_apart_from_outages() {
        let restarted = |before, now, seconds, seen_down| {
            has_restarted(before, now, Duration::from_secs(seconds), seen_down)
        };
        assert!(restarted(Some(1000), Some(5), 60, true));
        assert!(restarted(Some(1000), Some(5), 60, false));
        assert!(!restarted(Some(1000), Some(1060), 60, false));
        // A cable that was loose for a moment.
        assert!(!restarted(Some(1000), Some(1060), 60, true));
        // Two restarts in a row.
        assert!(restarted(Some(0), Some(0), 2, true));
        assert!(restarted(Some(3), Some(55), 60, true));
        assert!(!restarted(Some(0), Some(60), 60, false));
        // A switch that does not tell.
        assert!(restarted(None, None, 60, true));
        assert!(!restarted(None, None, 60, false));
    }

    #[test]
    fn cable_tests_are_read() {
        let port = PortId::Physical(3);
        let test = CableTest::parse(
            port,
            &json!({"errCode": 0, "CableDiagResult": {"pairA": {"status": "OK", "length": 11},
                "pairB": {"status": "Open", "length": 0}}}),
        )
        .unwrap();
        assert_eq!(test.pairs.len(), 2);
        assert_eq!(
            (test.pairs[0].meters, test.pairs[1].meters),
            (Some(11), None)
        );
        assert_eq!(CableTest::parse(port, &json!({"errCode": 0})), None);
        assert_eq!(
            CableTest::parse(port, &json!({"CableDiagResult": {}})),
            None
        );
    }

    #[test]
    fn passwords_have_rules() {
        for good in ["made-up1", "x~`!#_={}:;<,>()^|.$*[]/-"] {
            assert_eq!(check_password(good), Ok(()), "{good}");
        }
        for bad in [
            "abc",
            "admin",
            "password",
            "with space",
            "quote\"x",
            "back\\slash",
            "per%cent",
            "pl+us1",
            "\u{e9}\u{e9}\u{e9}\u{e9}",
            "a-password-that-has-33-characters",
        ] {
            let why = check_password(bad).unwrap_err();
            assert!(!why.contains(bad) || bad == "password", "{why}");
        }
    }

    #[test]
    fn hosts_have_rules() {
        for good in ["192.0.2.1", "host.example"] {
            assert!(check_host(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "host",
            "a b.example",
            "$(x).example",
            "-a.example",
            "a..b",
            "a.b;c",
        ] {
            assert!(check_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn networks_are_computed() {
        let change = AddressChange {
            ip: Ipv4Addr::new(192, 0, 2, 9),
            prefix: 24,
            gateway: None,
        };
        assert_eq!(change.mask(), Ipv4Addr::new(255, 255, 255, 0));
        assert!(change.contains(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!change.contains(Ipv4Addr::new(192, 0, 3, 1)));
        assert_eq!(netmask(0), Ipv4Addr::UNSPECIFIED);
        assert_eq!(netmask(32), Ipv4Addr::BROADCAST);
        assert_eq!(netmask(200), Ipv4Addr::BROADCAST);
    }

    #[test]
    fn what_goes_along_with_an_address_is_kept() {
        let change = |gateway| AddressChange {
            ip: Ipv4Addr::new(192, 0, 2, 9),
            prefix: 25,
            gateway,
        };
        let before = |gateway: &str| {
            AreaSettings::new(
                Area::Management,
                &json!({"vlanID": 7, "IP": "192.0.2.1", "defaultGateway": gateway, "dns1IP": "192.0.2.53",
                    "dns2IP": ""}),
            )
        };
        let router = Ipv4Addr::new(192, 0, 2, 100);
        let kept = new_address(&change(None), &before("192.0.2.100")).unwrap();
        assert_eq!((kept.vlan, kept.gateway), (7, Some(router)));
        assert_eq!(
            (kept.dns1.as_str(), kept.dns2.as_str()),
            ("192.0.2.53", "0.0.0.0")
        );
        for none in ["", "0.0.0.0"] {
            assert_eq!(
                new_address(&change(None), &before(none)).unwrap().gateway,
                None
            );
        }
        let given = new_address(&change(Some(router)), &before("")).unwrap();
        assert_eq!(given.gateway, Some(router));
        let empty = AreaSettings::new(Area::Management, &json!({}));
        assert!(new_address(&change(None), &empty).is_err());
    }
}
