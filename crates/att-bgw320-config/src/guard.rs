//! Changes that are undone if they cut the connection.
//!
//! The computer that changes the gateway's settings usually reaches the Internet through that gateway.
//! A wrong setting then also cuts off whoever made the change, be it a person or an AI agent that runs
//! elsewhere, and nobody is left to undo it. A guarded change runs to its end on this computer: it
//! watches the connection for a while, and puts the old settings back if the connection fails or if it
//! is told to stop.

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
/// How long to keep trying to put old settings back, and how often.
const ROLLBACK_LIMIT: Duration = Duration::from_secs(15 * 60);
const ROLLBACK_RETRY: Duration = Duration::from_secs(10);

/// How long a change is watched, and how.
#[derive(Debug, Clone)]
pub struct Guard {
    /// How long the connection has to survive the change.
    pub hold: Duration,
    /// How long the connection can fail before the change is undone.
    pub grace: Duration,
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
    /// Looks up a name.
    Lookup(String),
}

impl Probe {
    /// Whether the network can be used in this way right now.
    pub async fn works(&self) -> bool {
        let attempt = async {
            match self {
                Self::Tcp(address) => TcpStream::connect(address).await.is_ok(),
                Self::Lookup(name) => lookup_host((name.as_str(), 443))
                    .await
                    .is_ok_and(|mut addresses| addresses.next().is_some()),
            }
        };
        timeout(PROBE_TIMEOUT, attempt).await.unwrap_or(false)
    }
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
            // Names are cached, so several are used.
            probes: ["www.cloudflare.com", "www.google.com", "www.wikipedia.org"]
                .map(|name| Probe::Lookup(name.to_owned()))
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

/// The result of a guarded change.
#[derive(Debug)]
#[non_exhaustive]
pub enum Guarded {
    /// The change was made, and the connection survived it.
    Kept(Applied, GuardReport),
    /// The change was undone.
    Undone {
        /// Why.
        reason: String,
        /// What the settings are now.
        outcome: Aftermath,
        /// What was seen before.
        report: GuardReport,
    },
}

impl Gateway {
    /// Changes settings like [`Gateway::apply`], and puts the old ones back if the connection fails.
    ///
    /// `stop` ends the watch early, and undoes the change. `progress` is told what is going on.
    ///
    /// # Errors
    ///
    /// When the change cannot be made, in the same ways as [`Gateway::apply`]. The connection failing
    /// is not an error, but [`Guarded::Undone`].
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
        if checks.is_empty() {
            return Err(Error::Unavailable {
                page,
                what: "nothing works, so there is no connection to guard".to_owned(),
            });
        }
        let mut report = GuardReport {
            watched: checks.iter().map(|check| check.name.clone()).collect(),
            rounds: 0,
            failed_rounds: 0,
        };
        let before = self.settings(page).await?;
        progress(&format!("changing {page}"));
        let applied = match self.apply_from(&before, changes).await {
            Ok(applied) if applied.diffs.is_empty() => return Ok(Guarded::Kept(applied, report)),
            Ok(applied) => applied,
            // The change may have been made, and may have cut the connection.
            Err(error @ (Error::Http { .. } | Error::Status { .. })) => {
                return Ok(Guarded::Undone {
                    reason: error.to_string(),
                    outcome: self.undo(&before, &mut progress).await,
                    report,
                });
            }
            Err(error) => return Err(error),
        };
        progress(&format!(
            "changed; watching {} for {} s",
            report.watched.join(", "),
            guard.hold.as_secs()
        ));
        let watch = watch(&checks, guard, &mut report, &mut progress);
        let failure = tokio::select! {
            failure = watch => failure,
            () = &mut stop => Some("told to stop".to_owned()),
        };
        let Some(reason) = failure else {
            return Ok(Guarded::Kept(applied, report));
        };
        progress(&format!("undoing the change: {reason}"));
        Ok(Guarded::Undone {
            reason,
            outcome: self.undo(&before, &mut progress).await,
            report,
        })
    }

    /// Puts old settings back, for as long as it takes.
    async fn undo(&mut self, before: &PageSettings, progress: &mut impl FnMut(&str)) -> Aftermath {
        let deadline = Instant::now() + ROLLBACK_LIMIT;
        loop {
            let outcome = self.recover(before).await;
            let unknown = matches!(outcome, Aftermath::Unknown(_));
            if !unknown || Instant::now() > deadline {
                return outcome;
            }
            progress(&format!("cannot undo it yet: {outcome}"));
            sleep(ROLLBACK_RETRY).await;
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
            checks: Vec::new(),
        };
        let checks = [check("127.0.0.1:1".parse().unwrap())];
        let mut report = report();
        let reason = watch(&checks, &guard, &mut report, &mut |_| ()).await;
        assert!(reason.unwrap().starts_with("test did not work"));
        assert!(report.failed_rounds >= 2);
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
