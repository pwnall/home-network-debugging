//! Changes that are undone if they cut the connection.
//!
//! The computer that changes the gateway's settings usually reaches the Internet through that gateway.
//! A wrong setting then also cuts off whoever made the change, be it a person or an AI agent that runs
//! elsewhere, and nobody is left to undo it. A guarded change runs to its end on this computer: it
//! watches the connection for a while, and puts the old settings back if the connection fails or if it
//! is told to stop.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use serde::Serialize;
use tokio::time::{Instant, sleep};

pub use connection_check::{ConnectionCheck, Probe, WatchReport};
use connection_check::{watch, working};

use crate::client::Gateway;
use crate::error::{Aftermath, Error, Result};
use crate::page::Page;
use crate::settings::{Applied, Change, PageSettings};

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

/// The gateway, and the Internet over IPv4, IPv6 and by name.
#[must_use]
pub fn connection_checks(gateway: &str) -> Vec<ConnectionCheck> {
    let address = gateway.parse::<SocketAddr>().ok().or_else(|| {
        let address: IpAddr = gateway.parse().ok()?;
        Some(SocketAddr::new(address, 80))
    });
    let device = address.map(|address| ConnectionCheck::device("gateway", address, None));
    device
        .into_iter()
        .chain(ConnectionCheck::internet())
        .collect()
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
            checks: connection_checks(host),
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
    Kept(Applied, WatchReport),
    /// The change had to be undone. `outcome` says whether that worked.
    Undone {
        /// Why.
        reason: UndoReason,
        /// What the settings are now.
        outcome: Aftermath,
        /// What was seen before.
        report: WatchReport,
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
        let mut report = WatchReport::default();
        let prepare = async {
            let (checks, broken) = working(&guard.checks).await;
            for check in broken {
                progress(&format!(
                    "{} does not work, so it is not watched",
                    check.name
                ));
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
        let watch = watch(&checks, guard.hold, guard.grace, &mut report, &mut progress);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateway_and_the_internet_are_watched() {
        for (host, port) in [("192.0.2.1", 80), ("127.0.0.1:8080", 8080)] {
            let checks = connection_checks(host);
            let names: Vec<_> = checks.iter().map(|check| check.name.as_str()).collect();
            assert_eq!(names, ["gateway", "IPv4", "IPv6", "DNS"]);
            let Probe::Tcp { address, .. } = &checks[0].probes[0] else {
                panic!("{:?}", checks[0]);
            };
            assert_eq!(address.port(), port);
        }
    }

    #[test]
    fn address_changes_are_watched_for_longer_than_a_lease() {
        let hold = |page| Guard::for_page(page, "192.0.2.1").hold;
        assert!(hold(Page::IpPassthrough) > Duration::from_secs(600));
        assert!(hold(Page::FirewallAdvanced) < Duration::from_secs(600));
    }
}
