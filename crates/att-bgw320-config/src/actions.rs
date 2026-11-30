//! Things that the gateway does on request, as opposed to settings that it keeps.

use std::time::Duration;

use serde::Serialize;
use tokio::time::{Instant, sleep};

use crate::client::{AccessCode, Gateway};
use crate::document::{Document, State};
use crate::error::{Aftermath, Error, Result};
use crate::form::NONCE;
use crate::page::{Page, Risk, button_risk};
use crate::settings::Change;
use crate::status::SpeedResult;

const DIAGNOSTICS_POLL: Duration = Duration::from_secs(2);
const DIAGNOSTICS_LIMIT: Duration = Duration::from_secs(120);
const SPEED_TEST_POLL: Duration = Duration::from_secs(5);
const SPEED_TEST_LIMIT: Duration = Duration::from_secs(180);
/// How much the gateway's clock and this computer's can differ while waiting.
const RESTART_TOLERANCE: Duration = Duration::from_secs(60);

/// A step of filling in forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Fill in a field. Pulldowns that the page submits by itself are submitted.
    Set(Change),
    /// Press a button.
    Press(String),
}

/// A protocol to prefer when looking up names. The gateway was seen to use IPv4 anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prefer {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

/// A network test that the gateway runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkTest {
    /// Five echo requests.
    Ping,
    /// The route to a host.
    Traceroute,
    /// The address of a name. Was seen to give no output.
    Lookup,
}

impl NetworkTest {
    fn button(self) -> &'static str {
        match self {
            Self::Ping => "Ping",
            Self::Traceroute => "Trace",
            Self::Lookup => "Lookup",
        }
    }
}

/// The summary of a ping.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct PingSummary {
    /// Echo requests.
    pub sent: u32,
    /// Echo replies.
    pub received: u32,
    /// The fastest round trip.
    pub min_ms: Option<f64>,
    /// The average round trip.
    pub avg_ms: Option<f64>,
    /// The slowest round trip.
    pub max_ms: Option<f64>,
}

impl PingSummary {
    /// Reads the output of a ping.
    #[must_use]
    pub fn parse(output: &str) -> Option<Self> {
        let counts = output
            .lines()
            .find(|line| line.contains("packets transmitted"))?;
        let mut numbers = counts
            .split(',')
            .filter_map(|part| part.split_whitespace().next()?.parse::<u32>().ok());
        let (sent, received) = (numbers.next()?, numbers.next()?);
        let times: Vec<f64> = output
            .lines()
            .find(|line| line.starts_with("round-trip"))
            .and_then(|line| line.split_once('='))
            .map(|(_, values)| {
                values
                    .trim()
                    .trim_end_matches(" ms")
                    .split('/')
                    .filter_map(|value| value.trim().parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            sent,
            received,
            min_ms: times.first().copied(),
            avg_ms: times.get(1).copied(),
            max_ms: times.get(2).copied(),
        })
    }
}

/// A result of the gateway's diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    /// What was checked.
    pub name: String,
    /// `Pass`, `Fail`, `Skipped`, or `-` if it was not checked.
    pub result: String,
}

/// Something that interrupts the network or erases settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reset {
    /// Renews the lease of the public address.
    Address,
    /// Disconnects from the Internet, and connects again.
    Connection,
    /// Restarts the gateway.
    Restart,
    /// Sets the Wi-Fi settings back to the factory's.
    WifiSettings,
    /// Sets the firewall settings back to the factory's.
    FirewallSettings,
    /// Sets everything back to the factory's, and restarts.
    Factory,
}

/// What the gateway did after a button for a [`Reset`] was pressed.
#[derive(Debug, Clone, PartialEq)]
pub enum Pressed {
    /// It took the request.
    Done,
    /// It asks something first. Nothing happened yet. [`Gateway::run_steps`] can answer.
    Question(Box<Document>),
}

impl Reset {
    fn button(self) -> &'static str {
        match self {
            Self::Address => "ResetIP",
            Self::Connection => "ResetConn",
            Self::Restart => "Restart",
            Self::WifiSettings => "WReset",
            Self::FirewallSettings => "FReset",
            Self::Factory => "Reset",
        }
    }

    /// What this does to the network.
    #[must_use]
    pub fn risk(self) -> Risk {
        button_risk(Page::Resets, self.button())
    }
}

impl Gateway {
    /// Fills in forms on `page` step by step, and returns the page after each submission.
    ///
    /// Unlike [`Gateway::apply`], the result is not verified and not rolled back. This is for pages with
    /// lists and actions, which need several submissions.
    ///
    /// # Errors
    ///
    /// When a step is not possible, or the gateway shows an error after it.
    pub async fn run_steps(&mut self, page: Page, steps: &[Step]) -> Result<Vec<Document>> {
        // Fields that are filled in after the last submission would be lost.
        if !matches!(steps.last(), Some(Step::Press(_))) {
            return Err(Error::Unavailable {
                page,
                what: "the steps have to end with a button, as nothing else submits a form"
                    .to_owned(),
            });
        }
        let mut doc = self.read(page).await?;
        let mut shown = Vec::new();
        for step in steps {
            match step {
                Step::Set(change) => {
                    let form = doc
                        .forms
                        .iter_mut()
                        .find(|form| form.field(&change.name).is_some());
                    let Some(form) = form else {
                        return Err(Error::NoSuchField {
                            page,
                            name: change.name.clone(),
                            known: doc
                                .forms
                                .iter()
                                .flat_map(|form| form.settings().map(|f| f.name.clone()))
                                .collect(),
                        });
                    };
                    let old = form.field(&change.name).and_then(|f| f.value.clone());
                    form.set(page, &change.name, &change.value)?;
                    let field = form.field(&change.name).expect("the field was just set");
                    if field.submits_on_change && field.value != old {
                        let body = form.submission(page, None)?;
                        let action = form.action.clone();
                        doc = self.submit(page, &action, body).await?.page(page)?;
                        shown.push(doc.clone());
                    }
                }
                Step::Press(button) => {
                    let form = doc.forms.iter().find(|form| form.button(button).is_some());
                    let Some(form) = form else {
                        return Err(Error::NoSuchButton {
                            page,
                            name: button.clone(),
                            known: button_names(&doc),
                        });
                    };
                    if form.upload {
                        return Err(Error::Unavailable {
                            page,
                            what: "this library does not upload files".to_owned(),
                        });
                    }
                    let body = form.submission(page, Some(button))?;
                    let action = form.action.clone();
                    let submitted = self.submit(page, &action, body).await?;
                    let Some(next) = submitted.document else {
                        return Err(Error::Unexpected {
                            page,
                            what: format!(
                                "{button} was pressed, and leads to {}, which was not opened. Some such \
                                 pages only act when they are opened. `reset` opens them",
                                submitted.location.as_deref().unwrap_or("an empty page")
                            ),
                        });
                    };
                    doc = next;
                    shown.push(doc.clone());
                }
            }
            if let Some(notice) = doc.notice.as_ref().filter(|notice| notice.error) {
                return Err(Error::Rejected {
                    page,
                    message: notice.text.clone(),
                    outcome: Aftermath::Unknown(
                        "this was a raw form submission, so nothing was read back".to_owned(),
                    ),
                });
            }
        }
        Ok(shown)
    }

    /// Has the gateway test the network, and returns its output.
    ///
    /// # Errors
    ///
    /// When the test cannot be run, or gives no output.
    pub async fn network_test(
        &mut self,
        test: NetworkTest,
        host: &str,
        prefer: Prefer,
    ) -> Result<String> {
        let prefer = match prefer {
            Prefer::Ipv4 => "IPv4",
            Prefer::Ipv6 => "IPv6",
        };
        let steps = [
            Step::Set(Change::new("WebAddress", host)),
            Step::Set(Change::new("protopref", prefer)),
            Step::Press(test.button().to_owned()),
        ];
        let doc = self.run_diagnostics(&steps).await?;
        doc.output
            .filter(|output| !output.is_empty())
            .ok_or_else(|| Error::Unavailable {
                page: Page::Diagnostics,
                what: "the test gave no output".to_owned(),
            })
    }

    /// Runs the gateway's own diagnostics. Takes up to a minute.
    ///
    /// # Errors
    ///
    /// When the diagnostics cannot be run.
    pub async fn diagnose(&mut self) -> Result<Vec<Check>> {
        let press = [Step::Press("RunFullDiagnostics".to_owned())];
        let doc = self.run_diagnostics(&press).await?;
        let mut checks = checks_of(&doc, "");
        for page in [
            Page::DiagEthernet,
            Page::DiagAuthentication,
            Page::DiagIp,
            Page::DiagDns,
        ] {
            checks.extend(checks_of(&self.read(page).await?, page.title()));
        }
        Ok(checks)
    }

    /// Runs steps on the diagnostics page, and waits until it no longer reloads itself.
    async fn run_diagnostics(&mut self, steps: &[Step]) -> Result<Document> {
        let mut doc = self
            .run_steps(Page::Diagnostics, steps)
            .await?
            .pop()
            .ok_or_else(|| Error::Unavailable {
                page: Page::Diagnostics,
                what: "the gateway did not start the test".to_owned(),
            })?;
        let deadline = Instant::now() + DIAGNOSTICS_LIMIT;
        while doc.refresh_seconds.is_some() {
            if Instant::now() > deadline {
                return Err(Error::TimedOut {
                    what: "the gateway's test".to_owned(),
                    seconds: DIAGNOSTICS_LIMIT.as_secs(),
                });
            }
            sleep(DIAGNOSTICS_POLL).await;
            doc = self.open(Page::Diagnostics).await?;
        }
        Ok(doc)
    }

    /// Has the gateway test its speed to AT&T. Fills the Internet connection for about 20 seconds.
    ///
    /// # Errors
    ///
    /// When the test cannot be run, or does not finish.
    pub async fn speed_test(&mut self) -> Result<Vec<SpeedResult>> {
        let before = self.speed_history().await?;
        let press = [Step::Press("run".to_owned())];
        self.run_steps(Page::SpeedTest, &press).await?;
        let deadline = Instant::now() + SPEED_TEST_LIMIT;
        while Instant::now() < deadline {
            sleep(SPEED_TEST_POLL).await;
            let now = SpeedResult::parse_all(&self.read(Page::SpeedTest).await?);
            let new: Vec<_> = now
                .into_iter()
                .take_while(|result| !before.contains(result))
                .collect();
            let done = ["upstream", "downstream"]
                .iter()
                .all(|direction| new.iter().any(|result| result.direction == *direction));
            if done {
                return Ok(new);
            }
        }
        Err(Error::TimedOut {
            what: "the speed test".to_owned(),
            seconds: SPEED_TEST_LIMIT.as_secs(),
        })
    }

    /// Interrupts the network or erases settings.
    ///
    /// # Errors
    ///
    /// When the gateway refuses, or the button was not pressed. The connection ending after the button was
    /// pressed is not an error.
    pub async fn reset(&mut self, reset: Reset) -> Result<Pressed> {
        let page = Page::Resets;
        let doc = self.read(page).await?;
        let form = doc
            .form_with(reset.button())
            .ok_or_else(|| Error::NoSuchButton {
                page,
                name: reset.button().to_owned(),
                known: button_names(&doc),
            })?;
        let body = form.submission(page, Some(reset.button()))?;
        let answer = match self.post(page, &form.action, &body).await {
            Ok(answer) => answer,
            // The gateway went away without an answer.
            Err(Error::Http { source, .. }) if !source.is_connect() => return Ok(Pressed::Done),
            Err(error) => return Err(error),
        };
        let shown = match (answer.document(), answer.location()) {
            (Some(doc), _) => doc,
            (None, _) if answer.next() == Some(Page::Login) => {
                return Err(Error::SessionEnded(page));
            }
            // This is where it happens: the restart only starts when `restarting.ha` is requested. That page
            // is not in the list, because requesting it must not happen by accident.
            (None, Some(location)) if is_gateway_page(location) => {
                match self.get_path(location, answer.next()).await {
                    Ok(doc) => doc,
                    // It went away after the answer.
                    Err(Error::Http { .. } | Error::Status { .. }) => return Ok(Pressed::Done),
                    Err(error) => return Err(error),
                }
            }
            (None, location) => {
                return Err(Error::Unexpected {
                    page,
                    what: format!(
                        "pressing {} leads to {}",
                        reset.button(),
                        location.unwrap_or("nothing")
                    ),
                });
            }
        };
        if shown.state == State::Login {
            return Err(Error::SessionEnded(page));
        }
        if let Some(notice) = shown.notice.as_ref().filter(|notice| notice.error) {
            return Err(Error::Rejected {
                page,
                message: notice.text.clone(),
                outcome: Aftermath::Unknown("this is not a setting".to_owned()),
            });
        }
        // A question has other buttons than the page with the resets.
        let known = button_names(&doc);
        let asks = button_names(&shown)
            .iter()
            .any(|name| !known.contains(name))
            && matches!(answer.next(), None | Some(Page::Resets | Page::Restart))
            && shown.refresh_seconds.is_none();
        Ok(if asks {
            Pressed::Question(Box::new(shown))
        } else {
            Pressed::Done
        })
    }

    /// Waits until the gateway has restarted and answers again. Returns how long that took. `before` is
    /// its uptime before the restart.
    ///
    /// # Errors
    ///
    /// When it did not restart, or does not answer, within `limit`.
    pub async fn wait_for_restart(
        &mut self,
        before: Option<Duration>,
        limit: Duration,
        poll: Duration,
    ) -> Result<Duration> {
        let start = Instant::now();
        let mut away = false;
        while start.elapsed() < limit {
            sleep(poll).await;
            match self.system_info().await {
                Ok(system) => {
                    let restarted = match (before, system.uptime) {
                        (Some(before), Some(now)) => {
                            now + RESTART_TOLERANCE < before + start.elapsed() || now < before
                        }
                        _ => away,
                    };
                    if restarted {
                        return Ok(start.elapsed());
                    }
                }
                Err(_) => away = true,
            }
        }
        Err(Error::TimedOut {
            what: "the restart".to_owned(),
            seconds: limit.as_secs(),
        })
    }

    /// Changes the access code, and checks that the new one works. The gateway gets both codes as plain
    /// text.
    ///
    /// # Errors
    ///
    /// When the gateway refuses the new code, and [`Error::CodeNotChecked`] if the code was or may have been
    /// changed and it is not known whether the new one works.
    pub async fn set_access_code(&mut self, old: &AccessCode, new: &AccessCode) -> Result<()> {
        let steps = [
            Step::Set(Change::new("oldpassword", old.expose())),
            Step::Set(Change::new("newpassword", new.expose())),
            Step::Press("UseNew".to_owned()),
        ];
        // Problems with the session show up here, before anything is sent.
        self.read(Page::AccessCode).await?;
        match self.run_steps(Page::AccessCode, &steps).await {
            Ok(_) => {}
            Err(
                source @ (Error::Http { .. }
                | Error::Status { .. }
                | Error::Unexpected { .. }
                | Error::SessionsFull
                | Error::AccessCodeRejected { .. }),
            ) => {
                return Err(Error::CodeNotChecked {
                    certain: false,
                    source: Box::new(source),
                });
            }
            Err(error) => return Err(error),
        }
        self.use_access_code(new.clone());
        self.forget_rejection()?;
        let checked = self.check_access_code().await;
        checked.map_err(code_not_checked)
    }

    /// Sets the access code back to the printed one, without knowing the current one.
    ///
    /// # Errors
    ///
    /// When the gateway refuses, such as when `default` is not the printed code.
    pub async fn reset_access_code(&mut self, default: &AccessCode) -> Result<()> {
        const FORGOT: &str = "/cgi-bin/routerpasswd.ha?999";
        // A logged-in session gets another page at this address.
        self.forget_session();
        let mut doc = self.get_path(FORGOT, None).await?;
        if doc.state == State::CookieNeeded {
            doc = self.get_path(FORGOT, None).await?;
        }
        if doc.state == State::SessionsFull {
            return Err(Error::SessionsFull);
        }
        let unexpected = || Error::Unexpected {
            page: Page::AccessCode,
            what: "it does not show the form for a forgotten code".to_owned(),
        };
        let form = doc.form_with("hashdefpassword").ok_or_else(unexpected)?;
        let nonce = form
            .field(NONCE)
            .and_then(|field| field.value.clone())
            .ok_or_else(unexpected)?;
        let pairs = [
            (NONCE, nonce.clone()),
            ("defpassword", default.mask()),
            ("hashdefpassword", default.hash(&nonce)),
            ("DefContinue", "Continue".to_owned()),
        ]
        .map(|(name, value)| (name.to_owned(), value));
        let action = form.action.clone();
        // The redirect is not followed, as it leads to a page that needs a login with the new code.
        if !self
            .post(Page::Login, &action, &pairs)
            .await?
            .accepts_login()
        {
            return Err(Error::AccessCodeRejected {
                message: "it is not the printed code".to_owned(),
            });
        }
        self.use_access_code(default.clone());
        self.forget_rejection()?;
        // The session has to log in again, which checks the code.
        let checked = self.read(Page::AccessCode).await.map(drop);
        checked.map_err(code_not_checked)
    }
}

/// An error of checking a code that the gateway took. If it rejects the code after all, that says enough.
fn code_not_checked(source: Error) -> Error {
    match source {
        Error::AccessCodeRejected { .. } => source,
        source => Error::CodeNotChecked {
            certain: true,
            source: Box::new(source),
        },
    }
}

/// Whether a redirect leads to a page of the gateway itself.
fn is_gateway_page(location: &str) -> bool {
    location
        .strip_prefix("/cgi-bin/")
        .and_then(|rest| rest.strip_suffix(".ha"))
        .is_some_and(|name| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

fn button_names(doc: &Document) -> Vec<String> {
    doc.forms
        .iter()
        .flat_map(|form| form.buttons.iter().map(|button| button.name.clone()))
        .collect()
}

fn checks_of(doc: &Document, area: &str) -> Vec<Check> {
    doc.sections
        .iter()
        .flat_map(|section| section.rows())
        .filter_map(|row| match row {
            [name, result, ..] if !name.is_empty() && !result.is_empty() => Some(Check {
                name: if area.is_empty() {
                    name.clone()
                } else {
                    format!("{area}: {name}")
                },
                result: result.clone(),
            }),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_summaries_are_parsed() {
        let output = "PING 192.0.2.1 (192.0.2.1): 56 data bytes\n64 bytes from 192.0.2.1: seq=0 \
                      ttl=117 time=8.676 ms\n\n--- 192.0.2.1 ping statistics ---\n5 packets transmitted, \
                      4 packets received, 20% packet loss\nround-trip min/avg/max = 7.957/8.265/8.676 ms\n\
                      test done";
        let ping = PingSummary::parse(output).unwrap();
        assert_eq!((ping.sent, ping.received), (5, 4));
        assert_eq!(ping.min_ms, Some(7.957));
        assert_eq!(ping.max_ms, Some(8.676));

        let lost = "5 packets transmitted, 0 packets received, 100% packet loss\ntest done";
        let ping = PingSummary::parse(lost).unwrap();
        assert_eq!((ping.received, ping.avg_ms), (0, None));
        assert_eq!(PingSummary::parse("ping: bad address 'x'"), None);
    }

    #[test]
    fn only_redirects_to_the_gateway_are_followed() {
        assert!(is_gateway_page("/cgi-bin/restarting.ha"));
        for location in [
            "http://192.0.2.1/cgi-bin/restarting.ha",
            "//192.0.2.1/cgi-bin/restarting.ha",
            "/cgi-bin/../x.ha",
            "/cgi-bin/crestart.ha?1",
            "/cgi-bin/.ha",
            "/restarting.ha",
        ] {
            assert!(!is_gateway_page(location), "{location}");
        }
    }

    #[test]
    fn resets_are_never_harmless() {
        for reset in [
            Reset::Address,
            Reset::Connection,
            Reset::Restart,
            Reset::WifiSettings,
            Reset::FirewallSettings,
            Reset::Factory,
        ] {
            assert!(reset.risk() >= Risk::Disrupts, "{reset:?}");
        }
    }

    #[test]
    fn checks_are_read_from_rows() {
        let doc = Document::parse(
            r#"<h1>Troubleshoot</h1><form action="/cgi-bin/diag.ha"><table><tr><th>Ethernet</th>
            <td>Pass</td><td><input type="submit" name="EthDetails" value="Details"></td></tr>
            <tr><th>DNS</th><td>-</td><td></td></tr></table></form>"#,
        );
        let checks = checks_of(&doc, "");
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].result, "Pass");
        assert_eq!(checks_of(&doc, "X")[1].name, "X: DNS");
    }
}
