//! Changes that are undone if they cut the connection.
//!
//! The computer that changes the gateway's settings usually reaches the Internet through that gateway.
//! A wrong setting then also cuts off whoever made the change, be it a person or an AI agent that runs
//! elsewhere, and nobody is left to undo it. A guarded change runs to its end on this computer: it
//! watches the connection for a while, and puts the old settings back if the connection fails or if it
//! is told to stop.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;

use serde::Serialize;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, sleep, timeout};

use crate::client::Gateway;
use crate::error::{Aftermath, Error, Result};
use crate::page::Page;
use crate::settings::{Applied, Change, PageSettings};

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// How long to keep trying to put old settings back.
const ROLLBACK_LIMIT: Duration = Duration::from_secs(15 * 60);
/// How often the gateway can refuse to have them back.
const ROLLBACK_REFUSALS: u32 = 5;

/// How long a change is watched, and how.
#[derive(Debug, Clone)]
pub struct Guard {
    /// How long the connection has to survive the change.
    pub hold: Duration,
    /// How long the connection can fail before the change is undone.
    pub grace: Duration,
    /// The pause between attempts to undo a change.
    pub retry: Duration,
    /// What has to work.
    pub checks: Vec<ConnectionCheck>,
}

/// Something that works while the connection is good.
#[derive(Debug, Clone)]
pub struct ConnectionCheck {
    /// What is checked.
    pub name: String,
    /// How it is checked. One that works is enough.
    pub probes: Vec<Probe>,
}

/// One attempt to use the network.
#[derive(Debug, Clone)]
pub enum Probe {
    /// Opens a TCP connection to an address.
    Tcp(SocketAddr),
    /// Looks up a new name in a domain that has addresses for every name. Other names would be answered
    /// from a cache, without using the network.
    LookupIn(String),
}

impl Probe {
    /// Whether the network can be used in this way right now.
    pub async fn works(&self) -> bool {
        let attempt = async {
            match self {
                Self::Tcp(address) => TcpStream::connect(address).await.is_ok(),
                // The dot at the end keeps the local network's domain out.
                Self::LookupIn(domain) => lookup_host(format!("{}.{domain}.:443", fresh_label()))
                    .await
                    .is_ok_and(|mut addresses| addresses.next().is_some()),
            }
        };
        timeout(PROBE_TIMEOUT, attempt).await.unwrap_or(false)
    }
}

/// A name that nobody looked up before.
fn fresh_label() -> String {
    use std::hash::{BuildHasher, RandomState};
    format!("guard-{:016x}", RandomState::new().hash_one(0))
}

impl ConnectionCheck {
    /// Whether any of the probes works.
    pub async fn works(&self) -> bool {
        for probe in &self.probes {
            if probe.works().await {
                return true;
            }
        }
        false
    }

    /// The gateway, and the Internet over IPv4, IPv6 and by name.
    #[must_use]
    pub fn defaults(gateway: &str) -> Vec<Self> {
        let tcp = |addresses: &[&str]| -> Vec<Probe> {
            addresses
                .iter()
                .filter_map(|address| address.parse().ok().map(Probe::Tcp))
                .collect()
        };
        let mut checks = Vec::new();
        let gateway = if gateway.parse::<SocketAddr>().is_ok() {
            gateway.to_owned()
        } else {
            format!("{gateway}:80")
        };
        checks.push(Self {
            name: "gateway".to_owned(),
            probes: tcp(&[&gateway]),
        });
        checks.push(Self {
            name: "IPv4".to_owned(),
            probes: tcp(&["1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"]),
        });
        checks.push(Self {
            name: "IPv6".to_owned(),
            probes: tcp(&[
                "[2606:4700:4700::1111]:443",
                "[2001:4860:4860::8888]:443",
                "[2620:fe::fe]:443",
            ]),
        });
        checks.push(Self {
            name: "DNS".to_owned(),
            probes: ["github.io", "blogspot.com", "wordpress.com"]
                .map(|domain| Probe::LookupIn(domain.to_owned()))
                .to_vec(),
        });
        checks
    }
}

impl Guard {
    /// A guard for changes to `page` of the gateway at `host`.
    ///
    /// Devices keep using an old address until its lease ends, so that a wrong change to how addresses
    /// are handed out only shows after that. IP Passthrough leases last 10 minutes by default.
    #[must_use]
    pub fn for_page(page: Page, host: &str) -> Self {
        let hold = match page {
            Page::IpPassthrough | Page::Dhcp | Page::IpAllocation => 12 * 60,
            _ => 90,
        };
        Self {
            hold: Duration::from_secs(hold),
            grace: Duration::from_secs(45),
            retry: Duration::from_secs(10),
            checks: ConnectionCheck::defaults(host),
        }
    }
}

/// What became of a guarded change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardReport {
    /// What worked before the change, and was watched.
    pub watched: Vec<String>,
    /// How often the connection was checked.
    pub rounds: u32,
    /// How many of these found something broken.
    pub failed_rounds: u32,
}

/// Why a guarded change was undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
#[non_exhaustive]
pub enum UndoReason {
    /// The guard was told to stop.
    Stopped,
    /// Something that worked before the change did not work any more.
    ConnectionFailed(String),
    /// The change itself failed halfway.
    RequestFailed(String),
}

impl fmt::Display for UndoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopped => f.write_str("told to stop"),
            Self::ConnectionFailed(why) | Self::RequestFailed(why) => f.write_str(why),
        }
    }
}

/// The result of a guarded change.
#[derive(Debug)]
#[non_exhaustive]
pub enum Guarded {
    /// The change was made, and the connection survived it.
    Kept(Applied, GuardReport),
    /// The change had to be undone. `outcome` says whether that worked.
    Undone {
        /// Why.
        reason: UndoReason,
        /// What the settings are now.
        outcome: Aftermath,
        /// What was seen before.
        report: GuardReport,
    },
}

impl Gateway {
    /// Changes settings like [`Gateway::apply`], and puts the old ones back if the connection fails.
    ///
    /// `stop` ends the watch early, and undoes the change. Before the change, it only ends the call. While
    /// old settings are put back, it has no effect.
    ///
    /// `progress` is told what is going on. It must not panic, as nothing would be undone then. Mind that
    /// `eprintln!` panics once the terminal is gone.
    ///
    /// # Errors
    ///
    /// When the change cannot be made and the settings are as they were. The connection failing, and a
    /// change that failed halfway, are not errors, but [`Guarded::Undone`].
    pub async fn apply_guarded(
        &mut self,
        page: Page,
        changes: &[Change],
        guard: &Guard,
        stop: impl Future<Output = ()>,
        mut progress: impl FnMut(&str),
    ) -> Result<Guarded> {
        if page == Page::Dhcp && changes.iter().any(|change| change.name == "ipaddr") {
            return Err(Error::Unavailable {
                page,
                what: "a guard cannot follow the gateway to another address".to_owned(),
            });
        }
        let mut stop = pin!(stop);
        let mut report = GuardReport {
            watched: Vec::new(),
            rounds: 0,
            failed_rounds: 0,
        };
        let prepare = async {
            let mut checks = Vec::new();
            for check in &guard.checks {
                if check.works().await {
                    checks.push(check.clone());
                } else {
                    progress(&format!(
                        "{} does not work, so it is not watched",
                        check.name
                    ));
                }
            }
            (checks, self.settings(page).await)
        };
        let (checks, before) = tokio::select! {
            biased;
            () = &mut stop => {
                return Ok(Guarded::Undone {
                    reason: UndoReason::Stopped,
                    outcome: Aftermath::Unchanged,
                    report,
                });
            }
            prepared = prepare => prepared,
        };
        let before = before?;
        if checks.is_empty() {
            return Err(Error::Unavailable {
                page,
                what: "nothing works, so there is no connection to guard".to_owned(),
            });
        }
        report.watched = checks.iter().map(|check| check.name.clone()).collect();
        progress(&format!("changing {page}"));
        let applied = match self.apply_from(&before, changes).await {
            Ok(applied) if applied.diffs.is_empty() => return Ok(Guarded::Kept(applied, report)),
            Ok(applied) => applied,
            Err(error) if error.aftermath().is_none_or(Aftermath::is_good) => return Err(error),
            Err(error) => {
                return Ok(Guarded::Undone {
                    outcome: self.undo(&before, guard.retry, &mut progress).await,
                    reason: UndoReason::RequestFailed(error.chain()),
                    report,
                });
            }
        };
        progress(&format!(
            "changed; watching {} for {} s",
            report.watched.join(", "),
            guard.hold.as_secs()
        ));
        let watch = watch(&checks, guard, &mut report, &mut progress);
        let failure = tokio::select! {
            biased;
            () = &mut stop => Some(UndoReason::Stopped),
            failure = watch => failure.map(UndoReason::ConnectionFailed),
        };
        let Some(reason) = failure else {
            return Ok(Guarded::Kept(applied, report));
        };
        progress(&format!("undoing the change: {reason}"));
        Ok(Guarded::Undone {
            reason,
            outcome: self.undo(&before, guard.retry, &mut progress).await,
            report,
        })
    }

    /// Puts old settings back, for as long as it takes.
    async fn undo(
        &mut self,
        before: &PageSettings,
        retry: Duration,
        progress: &mut impl FnMut(&str),
    ) -> Aftermath {
        let deadline = Instant::now() + ROLLBACK_LIMIT;
        let mut refusals = 0;
        loop {
            let outcome = self.recover(before).await;
            match outcome {
                Aftermath::Unchanged | Aftermath::RolledBack(_) => return outcome,
                // Some changes cannot be undone, but the gateway may also just be busy.
                Aftermath::LeftChanged(_) => refusals += 1,
                Aftermath::Unknown(_) => {}
            }
            if refusals >= ROLLBACK_REFUSALS || Instant::now() > deadline {
                return outcome;
            }
            progress(&format!("cannot undo it yet: {outcome}"));
            sleep(retry).await;
        }
    }
}

/// Watches the connection. Returns why the change has to be undone, if it has to be.
async fn watch(
    checks: &[ConnectionCheck],
    guard: &Guard,
    report: &mut GuardReport,
    progress: &mut impl FnMut(&str),
) -> Option<String> {
    let start = Instant::now();
    let mut last_good = start;
    loop {
        let mut broken = Vec::new();
        for check in checks {
            if !check.works().await {
                broken.push(check.name.as_str());
            }
        }
        report.rounds += 1;
        if broken.is_empty() {
            if last_good != start && last_good.elapsed() > PROBE_INTERVAL * 2 {
                progress("everything works again");
            }
            last_good = Instant::now();
            if start.elapsed() >= guard.hold {
                return None;
            }
        } else {
            report.failed_rounds += 1;
            progress(&format!("not working: {}", broken.join(", ")));
            if last_good.elapsed() >= guard.grace {
                return Some(format!(
                    "{} did not work for {} s",
                    broken.join(", "),
                    last_good.elapsed().as_secs()
                ));
            }
        }
        sleep(PROBE_INTERVAL.min(guard.hold)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn check(address: SocketAddr) -> ConnectionCheck {
        ConnectionCheck {
            name: "test".to_owned(),
            probes: vec![Probe::Tcp(address)],
        }
    }

    fn report() -> GuardReport {
        GuardReport {
            watched: Vec::new(),
            rounds: 0,
            failed_rounds: 0,
        }
    }

    #[tokio::test]
    async fn one_working_probe_is_enough() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut check = check("127.0.0.1:1".parse().unwrap());
        assert!(!check.works().await);
        check.probes.push(Probe::Tcp(address));
        assert!(check.works().await);
    }

    #[tokio::test]
    async fn a_good_connection_survives_the_watch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guard = Guard {
            hold: Duration::from_millis(50),
            grace: Duration::ZERO,
            retry: Duration::ZERO,
            checks: Vec::new(),
        };
        let checks = [check(listener.local_addr().unwrap())];
        let mut report = report();
        assert_eq!(watch(&checks, &guard, &mut report, &mut |_| ()).await, None);
        assert!(report.rounds >= 2);
        assert_eq!(report.failed_rounds, 0);
    }

    #[tokio::test]
    async fn a_broken_connection_ends_the_watch_after_the_grace_time() {
        let guard = Guard {
            hold: Duration::from_millis(50),
            grace: Duration::from_millis(100),
            retry: Duration::ZERO,
            checks: Vec::new(),
        };
        let checks = [check("127.0.0.1:1".parse().unwrap())];
        let mut report = report();
        let reason = watch(&checks, &guard, &mut report, &mut |_| ()).await;
        assert!(reason.unwrap().starts_with("test did not work"));
        assert!(report.failed_rounds >= 2);
    }

    #[test]
    fn looked_up_names_are_new() {
        assert_ne!(fresh_label(), fresh_label());
    }

    #[test]
    fn every_default_probe_is_usable() {
        for host in ["192.0.2.1", "127.0.0.1:8080"] {
            let checks = ConnectionCheck::defaults(host);
            let counts: Vec<_> = checks.iter().map(|check| check.probes.len()).collect();
            assert_eq!(counts, [1, 3, 3, 3]);
        }
    }

    #[test]
    fn address_changes_are_watched_for_longer_than_a_lease() {
        let hold = |page| Guard::for_page(page, "192.0.2.1").hold;
        assert!(hold(Page::IpPassthrough) > Duration::from_secs(600));
        assert!(hold(Page::FirewallAdvanced) < Duration::from_secs(600));
    }
}
