//! Following a write until its end.
//!
//! The switch's web page takes the first `upgradeFinish` for a success, whatever else the switch says, and takes a lost
//! answer for a failure. This does neither:
//!
//! * An end only counts after it was seen several times in a row, and not before firmware can have been written at all.
//! * Both values have to say that it is done. One that says that it failed is an end as well.
//! * Nothing counts as the end but what the switch says, or a restart. If it does not say anything, this goes on for a
//!   long time, and then says that the end is not known.
//! * A restart only counts if the switch did not answer for a while, and then shows an uptime that fits to that, several
//!   times in a row. Somebody may just have set its clock.
//! * Nothing is sent again, and nothing stops this.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::Value;
use tokio::time::{Instant, sleep};

use super::state::UpgradeStatus;
use crate::client::{Failure, Switch};
use crate::error::Error;
use crate::json::one_line;
use crate::settings::Stop;

/// How often an end has to be seen in a row.
pub(super) const LOOKS: u32 = 3;

/// How many looks there are at least before it is too late for an end.
pub(super) const LEAST_LOOKS: u32 = 10;

/// What to say when told to stop.
const STAYS: &str =
    "told to stop, but the switch cannot be stopped, and somebody has to see the end. This goes on";

/// How often it is told that nothing changed.
const STILL: Duration = Duration::from_secs(60);

/// How far, in seconds, the switch's uptime can be ahead of this computer's clock after a restart.
const UPTIME_TOLERANCE: u64 = 5;

/// What a status can be the end of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Working,
    Finished,
    Failed,
    /// It says that it is done, but not how.
    Odd,
}

impl Phase {
    fn of(status: &UpgradeStatus) -> Self {
        if status.is_success() {
            Self::Finished
        } else if status.failure().is_some() {
            Self::Failed
        } else if status.is_working() {
            // Whether it says that it is finished, or not.
            Self::Working
        } else if status.finished == Some(true) {
            Self::Odd
        } else if status.is_idle() {
            Self::Idle
        } else {
            Self::Working
        }
    }
}

/// What the switch answered to the request to write.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// There is none so far.
    Open,
    /// It took it.
    Taken,
    /// It refused.
    Refused(String),
    /// It got lost. The switch may have taken the request.
    Lost(String),
    /// Another run sent the request.
    Unknown,
}

impl Answer {
    /// `Err` if nothing was sent.
    fn of(result: Result<Value, Failure>) -> Result<Self, Error> {
        match result {
            Ok(_) => Ok(Self::Taken),
            Err(Failure { error, sent: false }) => Err(error),
            Err(Failure { error, .. }) => Ok(match error {
                Error::Api { .. } | Error::Forbidden { .. } => Self::Refused(error.chain()),
                error => Self::Lost(error.chain()),
            }),
        }
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open | Self::Unknown => f.write_str("the switch did not answer so far"),
            Self::Taken => f.write_str("the switch took the request"),
            Self::Refused(why) => write!(f, "the switch refused: {why}"),
            Self::Lost(why) => write!(
                f,
                "the answer got lost, which does not mean that nothing is written: {why}"
            ),
        }
    }
}

/// How a write ended.
#[derive(Debug)]
pub(crate) enum End {
    /// Nothing was sent.
    NotSent(Error),
    /// The switch says in both ways that it is done.
    Finished,
    /// The switch says that it failed.
    Failed(String),
    /// The switch refused the request, and says that nothing is going on.
    Refused(String),
    /// The switch says that it is done, but not that it is good.
    Odd(String),
    /// The switch restarted.
    Restarted,
    /// The switch did not say anything that is an end.
    Unknown(String),
}

/// One look at the switch.
#[derive(Debug)]
enum Look {
    /// What it says, and its uptime if nothing is going on.
    Status(UpgradeStatus, Option<u64>),
    Nothing(String),
}

/// Since when a write goes on, and how long it can.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Began {
    /// For how long it went on before this began to look.
    pub before: Duration,
    pub since: Instant,
    /// An uptime of the switch before that.
    pub uptime: Option<u64>,
}

impl Began {
    fn elapsed(&self) -> Duration {
        self.before + self.since.elapsed()
    }
}

/// What is known so far.
#[derive(Debug)]
struct Follow {
    phase: Option<Phase>,
    /// How often that was seen in a row.
    looks: u32,
    /// When it was seen first.
    since: Instant,
    /// What the switch said last.
    said: String,
}

impl Follow {
    fn new() -> Self {
        Self {
            phase: None,
            looks: 0,
            since: Instant::now(),
            said: "nothing".to_owned(),
        }
    }

    /// Notes a status. Returns whether it is news.
    fn note(&mut self, status: &UpgradeStatus) -> bool {
        let phase = Phase::of(status);
        if self.phase == Some(phase) {
            self.looks += 1;
        } else {
            self.phase = Some(phase);
            self.looks = 1;
            self.since = Instant::now();
        }
        let said = status.to_string();
        let news = said != self.said;
        self.said = said;
        news
    }

    /// Notes that the switch did not answer.
    fn note_nothing(&mut self) {
        self.phase = None;
        self.looks = 0;
    }

    /// What to make of a write that should have ended long ago. `outage` is why the switch does not answer, if it does not.
    fn last_word(&self, outage: Option<String>) -> End {
        match outage {
            Some(why) => End::Unknown(format!("it does not answer ({why})")),
            // Nothing can be going on any more, and there has to be a way on.
            None if self.phase == Some(Phase::Idle) && self.looks >= LOOKS => End::Odd(
                "it says that nothing is going on, and never said how that ended".to_owned(),
            ),
            None => End::Unknown(format!("it says \"{}\"", self.said)),
        }
    }

    /// The end, if this is one.
    fn end(
        &self,
        answer: &Answer,
        elapsed: Duration,
        least: Duration,
        late: Duration,
    ) -> Option<End> {
        if self.looks < LOOKS {
            return None;
        }
        // While there is no answer, the switch may well be at it.
        if *answer == Answer::Open && self.since.elapsed() < late {
            return None;
        }
        match (self.phase?, answer) {
            (Phase::Idle, Answer::Refused(why)) => Some(End::Refused(why.clone())),
            (Phase::Failed, _) => Some(End::Failed(self.said.clone())),
            (Phase::Finished | Phase::Odd, _) if elapsed < least => None,
            (Phase::Finished | Phase::Odd, Answer::Refused(why)) => Some(End::Odd(format!(
                "it says \"{}\", but refused the request: {why}",
                self.said
            ))),
            (Phase::Finished, _) => Some(End::Finished),
            (Phase::Odd, _) => Some(End::Odd(format!("it says \"{}\"", self.said))),
            (Phase::Idle | Phase::Working, _) => None,
        }
    }
}

/// Notices a restart.
///
/// An uptime that is less than before can be that of a clock that was set, or one that stood still while the switch was
/// busy with writing. A switch that does not answer may be busy with that as well. So both have to be seen, and the switch
/// must not be up for longer than since it did not answer.
#[derive(Debug)]
struct Outage {
    /// The uptime before.
    uptime: Option<u64>,
    /// When the switch answered last.
    answered: Instant,
    /// When it answered for the last time before it did not.
    down_since: Option<Instant>,
    /// How often it looked like one after a restart, in a row.
    looks: u32,
}

impl Outage {
    fn new(began: Began) -> Self {
        Self {
            uptime: began.uptime,
            answered: Instant::now(),
            down_since: None,
            looks: 0,
        }
    }

    /// Notes that the switch did not answer.
    fn note_nothing(&mut self) {
        self.down_since.get_or_insert(self.answered);
        self.looks = 0;
    }

    /// Notes an answer, with an uptime if nothing is going on. Returns whether the switch restarted.
    fn note(&mut self, uptime: Option<u64>) -> bool {
        self.answered = Instant::now();
        let restarted = match (self.uptime, uptime, self.down_since) {
            (Some(before), Some(now), Some(down_since)) => {
                let most = down_since.elapsed().as_secs() + UPTIME_TOLERANCE;
                now < before && now <= most
            }
            _ => false,
        };
        self.looks = match restarted {
            true => self.looks + 1,
            false => 0,
        };
        self.looks >= LOOKS
    }
}

/// A request to write that may still have to be sent. `None` if another run sent it.
pub(crate) type Sending<'a> = Option<Pin<Box<dyn Future<Output = Result<Value, Failure>> + 'a>>>;

impl Switch {
    /// Follows a write until its end. The request is sent by another client, and is never sent again.
    ///
    /// If it is time to stop, that is told, and has no effect.
    pub(crate) async fn follow(
        &mut self,
        mut sending: Sending<'_>,
        began: Began,
        stop: &mut Stop<'_>,
        progress: &mut dyn FnMut(&str),
    ) -> End {
        let timing = self.timing().clone();
        let mut answer = match sending {
            Some(_) => Answer::Open,
            None => Answer::Unknown,
        };
        let mut follow = Follow::new();
        let mut restart = Outage::new(began);
        let mut told_to_stop = false;
        let mut told = Instant::now();
        let mut outage = None;
        let mut looks = 0;
        loop {
            let look = {
                let look = async {
                    sleep(timing.write_poll).await;
                    self.look_at_write().await
                };
                let mut look = std::pin::pin!(look);
                loop {
                    let result = async {
                        match &mut sending {
                            Some(sending) => sending.await,
                            None => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        biased;
                        result = result => {
                            sending = None;
                            answer = match Answer::of(result) {
                                Ok(answer) => answer,
                                Err(error) => return End::NotSent(error),
                            };
                            progress(&answer.to_string());
                        }
                        () = stop.wait(), if !told_to_stop => {
                            told_to_stop = true;
                            progress(STAYS);
                        }
                        look = &mut look => break look,
                    }
                }
            };
            match look {
                Look::Nothing(why) => {
                    if outage.is_none() {
                        progress(&format!("the switch does not answer now: {why}"));
                        told = Instant::now();
                    }
                    outage = Some(why);
                    follow.note_nothing();
                    restart.note_nothing();
                }
                Look::Status(status, uptime) => {
                    if restart.note(uptime) {
                        return End::Restarted;
                    }
                    let was_away = outage.take().is_some();
                    if follow.note(&status) || was_away {
                        progress(&format!("the switch says: {}", one_line(&follow.said)));
                        told = Instant::now();
                    }
                }
            }
            let elapsed = began.elapsed();
            if let Some(end) = follow.end(&answer, elapsed, timing.write_least, timing.write_late) {
                return end;
            }
            // However late this began to look, and however slow this computer is.
            looks += 1;
            if looks >= LEAST_LOOKS && elapsed >= timing.write_limit {
                return follow.last_word(outage);
            }
            if told.elapsed() >= STILL {
                progress(&format!(
                    "still waiting, since {} minutes. Do not touch the switch",
                    elapsed.as_secs() / 60
                ));
                told = Instant::now();
            }
        }
    }

    /// Asks the switch how far it is, and for how long it is up if it may have restarted.
    async fn look_at_write(&mut self) -> Look {
        let status = match self.upgrade_status().await {
            Ok(status) => status,
            Err(error) => return Look::Nothing(error.chain()),
        };
        // A restart forgets about writes, so there is nothing to see of one otherwise.
        if Phase::of(&status) != Phase::Idle {
            return Look::Status(status, None);
        }
        match self.system().await {
            Ok(system) => Look::Status(status, system.uptime_s),
            Err(error) => Look::Nothing(error.chain()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(finished: bool, text: &str) -> UpgradeStatus {
        UpgradeStatus {
            finished: Some(finished),
            status: Some(text.to_owned()),
        }
    }

    const LEAST: Duration = Duration::from_secs(20);
    const LATE: Duration = Duration::from_secs(60);
    const LONG: Duration = Duration::from_secs(100);

    fn end(follow: &Follow, answer: &Answer, elapsed: Duration) -> Option<End> {
        follow.end(answer, elapsed, LEAST, LATE)
    }

    fn seen(looks: &[UpgradeStatus]) -> Follow {
        let mut follow = Follow::new();
        for look in looks {
            follow.note(look);
        }
        follow
    }

    #[test]
    fn a_success_has_to_be_seen_for_a_while() {
        let done = status(true, "Upgrade Finish");
        let taken = Answer::Taken;
        let two = seen(&[done.clone(), done.clone()]);
        assert!(end(&two, &taken, LONG).is_none());
        let three = seen(&[done.clone(), done.clone(), done.clone()]);
        assert!(matches!(end(&three, &taken, LONG), Some(End::Finished)));
        // Nothing can have been written so fast.
        assert!(end(&three, &taken, Duration::from_secs(19)).is_none());
        // It went back to work.
        let again = seen(&[
            done.clone(),
            done.clone(),
            status(false, "Image Writing"),
            done.clone(),
        ]);
        assert!(end(&again, &taken, LONG).is_none());
        let mut away = seen(&[done.clone(), done.clone()]);
        away.note_nothing();
        away.note(&done);
        assert!(end(&away, &taken, LONG).is_none());
        // Whether the answer got lost, or another run got it, is of no interest.
        for answer in [Answer::Lost(String::new()), Answer::Unknown] {
            assert!(matches!(end(&three, &answer, LONG), Some(End::Finished)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_is_open_is_waited_for() {
        let three = seen(&[const { (true, "Upgrade Finish") }; 3].map(|(f, t)| status(f, t)));
        assert!(end(&three, &Answer::Open, LONG).is_none());
        sleep(LATE).await;
        assert!(matches!(
            end(&three, &Answer::Open, LONG),
            Some(End::Finished)
        ));
    }

    #[test]
    fn what_is_not_a_success_is_not_called_one() {
        let end = |finished, text: &str, answer: &Answer| {
            let look = status(finished, text);
            end(&seen(&[look.clone(), look.clone(), look]), answer, LONG)
        };
        let taken = Answer::Taken;
        let refused = Answer::Refused("no".to_owned());
        // So ends every write of 1.00.16.
        assert!(matches!(end(true, "None", &taken), Some(End::Finished)));
        // The page would take these for a success. The last one may still be about an earlier write.
        assert!(end(true, "Image Writing", &taken).is_none());
        assert!(matches!(
            end(true, "Firmware Check Fail", &taken),
            Some(End::Failed(_))
        ));
        // And it would wait for ever here.
        assert!(matches!(
            end(false, "Download Fail", &taken),
            Some(End::Failed(_))
        ));
        assert!(matches!(
            end(true, "Upgrade Finish", &refused),
            Some(End::Odd(_))
        ));
        assert!(matches!(
            end(false, "None", &refused),
            Some(End::Refused(_))
        ));
        for (finished, text) in [
            (false, "None"),
            (false, "Image Writing"),
            (false, "Upgrade Success"),
        ] {
            assert!(end(finished, text, &taken).is_none(), "{text}");
        }
        // It is at it, whatever it answered.
        assert!(end(false, "Image Writing", &refused).is_none());
    }

    /// Whether a switch that was up for 5000 seconds restarted, if it does not answer for so long, and then shows uptimes.
    async fn restarts(seconds: u64, uptimes: [u64; 3]) -> bool {
        let mut outage = Outage::new(Began {
            before: Duration::ZERO,
            since: Instant::now(),
            uptime: Some(5000),
        });
        if seconds > 0 {
            sleep(Duration::from_secs(seconds)).await;
            outage.note_nothing();
        }
        let mut restarted = false;
        for uptime in uptimes {
            assert!(!restarted);
            restarted = outage.note(Some(uptime));
        }
        restarted
    }

    #[tokio::test(start_paused = true)]
    async fn a_clock_that_is_set_is_not_a_restart() {
        assert!(restarts(90, [10, 12, 14]).await);
        assert!(restarts(90, [0, 0, 0]).await);
        // Without an outage, and with one that was shorter than that.
        assert!(!restarts(0, [10, 12, 14]).await);
        assert!(!restarts(0, [0, 0, 0]).await);
        assert!(!restarts(90, [100, 102, 104]).await);
        // It went on, or stood still.
        assert!(!restarts(90, [5090, 5092, 5094]).await);
        assert!(!restarts(90, [5000, 5000, 5000]).await);
        // Once is not enough.
        assert!(!restarts(90, [10, 5092, 10]).await);
        let mut unknown = Outage::new(Began {
            before: Duration::ZERO,
            since: Instant::now(),
            uptime: None,
        });
        unknown.note_nothing();
        assert!(!(0..5).any(|_| unknown.note(Some(1))));
    }

    #[test]
    fn the_last_word_is_careful() {
        let three = |finished, text: &str| {
            let look = status(finished, text);
            seen(&[look.clone(), look.clone(), look])
        };
        assert!(matches!(three(false, "None").last_word(None), End::Odd(_)));
        for follow in [
            three(false, "Image Writing"),
            seen(&[status(false, "None")]),
            seen(&[]),
        ] {
            assert!(matches!(follow.last_word(None), End::Unknown(_)));
        }
        let away = three(false, "None").last_word(Some("no route".to_owned()));
        assert!(matches!(away, End::Unknown(why) if why.contains("no route")));
    }

    #[test]
    fn answers_are_told_apart() {
        let api = || Error::Api {
            what: "x".to_owned(),
            code: 4305,
            message: String::new(),
        };
        let failure = |error, sent| Err(Failure { error, sent });
        assert_eq!(Answer::of(Ok(Value::Null)).unwrap(), Answer::Taken);
        assert!(matches!(
            Answer::of(failure(api(), true)),
            Ok(Answer::Refused(_))
        ));
        // The session may have ended because the switch took it.
        for error in [
            Error::SessionExpired {
                what: "x".to_owned(),
            },
            Error::Status {
                what: "x".to_owned(),
                status: 500,
            },
        ] {
            assert!(matches!(
                Answer::of(failure(error, true)),
                Ok(Answer::Lost(_))
            ));
        }
        assert!(Answer::of(failure(api(), false)).is_err());
    }
}
