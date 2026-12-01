//! The switch's clock.
//!
//! What is known about it:
//!
//! * A clock that nobody set counts from the beginning of the year 2000 since the switch started. Time servers
//!   (SNTP) need a router and name servers, which the switches of this project do not have.
//! * It is in the area `time`, as `manualTime`. The web page sets it together with the zone, with the request that
//!   this library sends as well. It leaves out the values for time servers and daylight saving time.
//! * When the switch restarts, a clock that was set goes back to when the settings were last saved to flash, as far as
//!   was seen.
//! * Tokens of sessions are JSON Web Tokens, which expire at a time. So a clock that jumps may end all sessions at
//!   once. Reading back logs in again then. A login that is not taken at that moment is tried again later, and is not
//!   taken for a wrong password.
//! * It is not known whether the uptime goes along with the clock. If it does, a clock that is set back looks like a
//!   restart. [`Switch::set_clock`] finds out, says so, and remembers by how much.
//!
//! The switch says success about things that it ignores. So the clock has to be close to what it was set to, and it has
//! to have jumped. That also tells a small correction from none.
//!
//! Setting the clock is not undone, whatever goes wrong. A clock that runs cannot be put back exactly, the old time
//! was wrong, and neither does anything to the network. What is left of a change that failed is told instead.

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::time::{Instant, sleep};

use crate::api::{Request, clock_settings};
use crate::area::{Area, Risk};
use crate::client::{Identity, Switch};
use crate::error::{Aftermath, Error, Result};
use crate::json::{Lenient, one_line};
use crate::settings::{AreaSettings, Diff, Key, READ_BACKS};
use crate::status::{CLOCK_IS_SET, SystemInfo};
use crate::store::{MovedUptime, UPTIME_TOLERANCE};

/// 1 January 2000, 2026 and 2036. The web page offers the years from 2000 to 2035.
const YEAR_2000: u64 = 946_684_800;
const YEAR_2026: u64 = 1_767_225_600;
const YEAR_2036: u64 = 2_082_758_400;

/// How far, in seconds, a clock can certainly be off after it was set. The switch may take a moment.
const CLOSE: f64 = 3.0;

/// How far, in seconds, a clock can certainly be off without being worth setting. It only tells whole seconds.
const RIGHT: f64 = 1.0;

/// A change of the clock by more seconds than this is a jump.
const JUMP: f64 = 60.0;

/// An answer that took longer does not tell the time well. A login may have come first.
const SLOW: Duration = Duration::from_secs(2);

/// How often the clock is read to get a good answer.
const LOOKS: u32 = 3;

/// How many logins reading back can take. More mean that no session lasts.
const MOST_LOGINS: u32 = 3;

/// How many logins that fail reading back can take. Too many lock all logins.
const MOST_FAILED_LOGINS: u32 = 2;

/// A jump by less, in seconds, can also be a clock that drifts while it is read back.
const LEAST_JUMP: f64 = 0.02;

/// The settings without which the clock is not what it was set to. The others only tell the web page what to show.
const ESSENTIAL: [&str; 2] = ["sntpEnable", "sntpTimeZone"];

/// The name of the clock in the area `time`.
const TIME: &str = "manualTime";

/// A time in UTC, as in `2026-11-30 12:00:00`.
#[must_use]
pub fn utc(unix_time: u64) -> String {
    let days = unix_time / 86400;
    let seconds = unix_time % 86400;
    // The civil calendar from the number of days. A year starts in March here, so that the leap day is its last.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// Reads a time like `2026-11-30T12:00:00+00:00`. Returns seconds since 1970. `None` if it is not one.
#[must_use]
pub fn parse_time(text: &str) -> Option<u64> {
    let (local, zone) = text.split_at_checked("YYYY-MM-DDTHH:MM:SS".len())?;
    let (date, time) = local.split_once('T')?;
    let [year, month, day] = numbers(date, '-')?;
    let [hour, minute, second] = numbers(time, ':')?;
    // As above, the other way around.
    let from_march = (month + 9) % 12;
    let year = year.checked_sub(i64::from(month <= 2))?;
    let (era, year_of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let day_of_year = (153 * from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let seconds = days * 86400 + hour * 3600 + minute * 60 + second;
    // There is no 30 February, and no 25 o'clock.
    let right = utc(u64::try_from(seconds).ok()?) == local.replace('T', " ");
    let seconds = seconds - zone_seconds(zone)?;
    u64::try_from(seconds).ok().filter(|_| right)
}

/// Three numbers, without signs.
fn numbers(text: &str, between: char) -> Option<[i64; 3]> {
    let number = |part: &str| {
        let digits = part.bytes().all(|byte| byte.is_ascii_digit());
        part.parse().ok().filter(|_| digits)
    };
    let parts: Option<Vec<i64>> = text.split(between).map(number).collect();
    parts?.try_into().ok()
}

/// How far a zone like `+01:00` is ahead of UTC, in seconds.
fn zone_seconds(zone: &str) -> Option<i64> {
    if zone == "Z" {
        return Some(0);
    }
    let (sign, rest) = match zone.split_at_checked(1)? {
        ("+", rest) => (1, rest),
        ("-", rest) => (-1, rest),
        _ => return None,
    };
    let [hours, minutes, _] = numbers(&format!("{rest}:0"), ':')?;
    (rest.find(':') == Some(2) && rest.len() == 5 && hours <= 14 && minutes < 60)
        .then_some(sign * (hours * 3600 + minutes * 60))
}

/// Text as the API has it, with the zone of UTC.
fn as_sent(unix_time: u64) -> String {
    format!("{}+00:00", utc(unix_time).replace(' ', "T"))
}

/// What is certain of a difference that is known up to some uncertainty.
fn certain(difference: f64, uncertainty: f64) -> f64 {
    (difference.abs() - uncertainty)
        .max(0.0)
        .copysign(difference)
}

/// What the switch's clock showed, and how that compares with this computer's clock.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Clock {
    /// As the switch shows it, such as `2026-11-30T12:00:00+00:00`. In its own zone.
    pub text: String,
    /// Seconds since 1970.
    pub unix_time: u64,
    /// Whether somebody set it. One that nobody set is in the year 2000 or so.
    pub is_set: bool,
    /// How many seconds it is ahead of this computer's clock. Negative if it is behind.
    pub ahead_s: f64,
    /// How far, in seconds, `ahead_s` can be off. The switch only tells whole seconds, and the answer takes a moment.
    pub uncertainty_s: f64,
    /// The zone in which the switch shows times, such as `+00:00`.
    pub zone: Option<String>,
    /// Whether the switch asks time servers.
    pub sntp: Option<bool>,
}

impl Clock {
    /// Reads the `time` area. `local` is what this computer's clock showed in the middle of the request, which took
    /// `seconds`.
    fn parse(value: &Value, local: f64, seconds: f64) -> Result<Self> {
        let answer = |why: String| Error::Answer {
            what: Area::Time.to_string(),
            why,
        };
        let text = value
            .text(TIME)
            .ok_or_else(|| answer(format!("it has no {TIME}")))?;
        let unix_time = parse_time(&text).ok_or_else(|| {
            let text = one_line(&text);
            answer(format!("its {TIME} is not a time: {text}"))
        })?;
        Ok(Self {
            text,
            unix_time,
            is_set: unix_time > CLOCK_IS_SET,
            // It can have shown this for up to a second.
            ahead_s: unix_time as f64 + 0.5 - local,
            uncertainty_s: 0.5 + seconds / 2.0,
            zone: value.text("sntpTimeZone"),
            sntp: value.flag("sntpEnable"),
        })
    }
}

/// A time that a clock can be set to. It goes on from the moment when this was made.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Target {
    unix_time: f64,
    since: Instant,
}

impl Target {
    /// The time of this computer.
    ///
    /// # Errors
    ///
    /// When this computer's clock is clearly wrong: this library is from 2026.
    pub fn now() -> Result<Self> {
        Self::of_computer(crate::unix_time_f64())
    }

    fn of_computer(unix_time: f64) -> Result<Self> {
        if unix_time < YEAR_2026 as f64 {
            return Err(Error::Invalid {
                what: format!(
                    "this computer's clock is at {} UTC, which cannot be right. Set it first",
                    utc(unix_time as u64)
                ),
            });
        }
        Self::starting(unix_time)
    }

    /// Any time that the web page can set, in seconds since 1970.
    ///
    /// # Errors
    ///
    /// When it is not one of the years from 2000 to 2035.
    pub fn at(unix_time: u64) -> Result<Self> {
        Self::starting(unix_time as f64)
    }

    fn starting(unix_time: f64) -> Result<Self> {
        if !(YEAR_2000 as f64..YEAR_2036 as f64).contains(&unix_time) {
            return Err(Error::Invalid {
                what: "a switch's clock can be set to the years from 2000 to 2035".to_owned(),
            });
        }
        Ok(Self {
            unix_time,
            since: Instant::now(),
        })
    }

    /// What the clock should show at a moment.
    fn when(&self, at: Instant) -> f64 {
        self.unix_time + at.duration_since(self.since).as_secs_f64()
    }

    /// What to send at this moment.
    fn text(&self) -> String {
        as_sent(self.when(Instant::now()).round() as u64)
    }

    /// How long it takes until a second begins.
    fn until_next_second(&self) -> Duration {
        let now = self.when(Instant::now());
        Duration::from_secs_f64(now.ceil() - now)
    }
}

/// One look at the clock.
#[derive(Debug, Clone, PartialEq)]
struct Reading {
    clock: Clock,
    /// The moment for which the clock is.
    at: Instant,
    settings: AreaSettings,
}

impl Reading {
    /// The clock is a second long, so this is the middle of it.
    fn time(&self) -> f64 {
        self.clock.unix_time as f64 + 0.5
    }

    /// How many seconds the clock is certainly ahead of where it should be.
    fn off(&self, target: &Target) -> f64 {
        certain(self.time() - target.when(self.at), self.clock.uncertainty_s)
    }

    /// Whether the clock is close to where it should be.
    fn is_at(&self, target: &Target) -> bool {
        self.off(target).abs() <= CLOSE
    }

    /// Whether the clock was worth setting at an earlier look, and has not certainly been set since then.
    fn stayed_wrong(&self, target: &Target, earlier: &Self) -> bool {
        let off = earlier.off(target);
        // If it is ahead, it has to jump back.
        off.abs() > RIGHT && self.jump_since(earlier) * -off.signum() < LEAST_JUMP
    }

    /// How many seconds the clock certainly jumped ahead since an earlier look.
    fn jump_since(&self, earlier: &Self) -> f64 {
        let passed = self.at.duration_since(earlier.at).as_secs_f64();
        certain(
            self.time() - earlier.time() - passed,
            self.clock.uncertainty_s + earlier.clock.uncertainty_s,
        )
    }

    /// What is different from an earlier look. A clock that just went on is not.
    fn left_since(&self, earlier: &Self) -> Vec<Diff> {
        let mut left = earlier.settings.diff(&self.settings);
        if self.jump_since(earlier).abs() > RIGHT {
            left.push(time_diff(&earlier.clock.text, &self.clock.text));
        }
        left
    }

    /// What is not as it was sent after an earlier look, with the value that was sent in `before`.
    fn wrong(&self, target: &Target, earlier: &Self) -> Vec<Diff> {
        let mut wrong: Vec<_> = not_there(&self.settings)
            .filter(|diff| ESSENTIAL.contains(&diff.key.name.as_str()))
            .map(|diff| Diff {
                before: diff.after,
                after: diff.before,
                ..diff
            })
            .collect();
        if !self.is_at(target) || self.stayed_wrong(target, earlier) {
            let wanted = as_sent(target.when(self.at).round() as u64);
            wrong.push(time_diff(&wanted, &self.clock.text));
        }
        wrong
    }
}

fn time_diff(before: &str, after: &str) -> Diff {
    Diff {
        area: Area::Time,
        key: Key::new(None, TIME),
        before: Some(before.into()),
        after: Some(after.into()),
    }
}

/// The settings that are sent along with a time, and that the switch does not have.
fn not_there(settings: &AreaSettings) -> impl Iterator<Item = Diff> + '_ {
    clock_settings().into_iter().filter_map(|(name, value)| {
        let found = settings.get(None, name);
        (found != Some(&value)).then(|| Diff {
            area: Area::Time,
            key: Key::new(None, name),
            before: found.cloned(),
            after: Some(value),
        })
    })
}

/// What setting the clock would do. Nothing was sent so far.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClockPlan {
    /// The switch.
    pub switch: Identity,
    /// The clock as it is.
    pub clock: Clock,
    /// What would be sent, if it were sent at once.
    pub time: String,
    /// The settings that change along with the clock, as the web page sends all of them.
    pub diffs: Vec<Diff>,
    /// What this can do to the network.
    pub risk: Risk,
    /// What a person should know before confirming.
    pub notes: Vec<String>,
    /// Whether the clock or its zone is wrong. Otherwise, nothing is sent.
    pub needed: bool,
    /// What the clock and its settings were.
    #[serde(skip)]
    before: Reading,
    #[serde(skip)]
    target: Target,
}

impl ClockPlan {
    fn new(switch: Identity, reading: Reading, target: &Target) -> Self {
        let diffs: Vec<_> = not_there(&reading.settings).collect();
        let off = reading.off(target);
        let needed = off.abs() > RIGHT
            || diffs
                .iter()
                .any(|diff| ESSENTIAL.contains(&diff.key.name.as_str()));
        Self {
            switch,
            clock: reading.clock.clone(),
            time: target.text(),
            notes: notes_about(&reading.clock, off, &diffs),
            diffs,
            risk: Risk::Inert,
            needed,
            before: reading,
            target: *target,
        }
    }

    /// Whether there is nothing to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.needed
    }
}

/// What a person should know before a clock is set that is `off`.
fn notes_about(clock: &Clock, off: f64, diffs: &[Diff]) -> Vec<String> {
    let mut notes = Vec::new();
    let changes = |name: &str| diffs.iter().any(|diff| diff.key.name == name);
    if changes("sntpEnable") && clock.sntp == Some(true) {
        notes.push("the switch does not ask time servers (SNTP) any more".to_owned());
    }
    if changes("sntpTimeZone") {
        notes.push(format!(
            "the zone changes from {} to +00:00, so the switch shows UTC from now on, also on its web page",
            clock.zone.as_deref().unwrap_or("unknown")
        ));
    }
    if off.abs() > JUMP {
        notes.push(
            "sessions with the switch may end, also the ones of its web page, as they expire at a time"
                .to_owned(),
        );
    }
    if off > JUMP {
        notes.push(
            "the clock goes back, so the log is not in the order of its times any more".to_owned(),
        );
    }
    notes
}

/// What came of setting the clock.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ClockSet {
    /// The switch.
    pub switch: Identity,
    /// Whether something was sent. A clock that is right is left alone.
    pub sent: bool,
    /// The clock before.
    pub before: Clock,
    /// The clock now.
    pub clock: Clock,
    /// The settings that changed along with the clock.
    pub diffs: Vec<Diff>,
    /// What a person should know.
    pub notes: Vec<String>,
}

/// The uptime before the clock is set.
#[derive(Debug, Clone, Copy)]
struct OldUptime {
    /// What the switch shows.
    shown: u64,
    at: Instant,
    /// By how many seconds the clock has to jump.
    jump: i64,
    /// What the uptime is if it goes along.
    along: MovedUptime,
}

/// What became of the uptime when the clock was set.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Uptime {
    /// It went on, or is not known.
    GoesOn,
    /// It went along with the clock.
    WentAlong,
    /// The same for a clock that went back by more than the switch was up. The uptime does not get less than 0.
    StartsOver,
    /// It started over, and not because of the clock.
    Restarted,
}

impl Uptime {
    /// `usual` is what it is if the clock has nothing to do with it, and `along` if it goes along. `is_set` is whether
    /// the clock is as it was set.
    ///
    /// An uptime that starts over looks like a restart. But a clock that got lost in a restart is not as it was set.
    /// For one that does not get lost, the next look at the uptime tells.
    fn judge(now: u64, usual: u64, along: u64, is_set: bool) -> Self {
        if now.abs_diff(usual) <= UPTIME_TOLERANCE {
            Self::GoesOn
        } else if is_set && now.abs_diff(along) <= UPTIME_TOLERANCE {
            if along <= UPTIME_TOLERANCE {
                Self::StartsOver
            } else {
                Self::WentAlong
            }
        } else if now < usual {
            Self::Restarted
        } else {
            // Odd, and not a restart in any case.
            Self::GoesOn
        }
    }

    /// What a person should know about a clock that jumped by so many seconds.
    fn note(self, jump: i64) -> Option<String> {
        match self {
            Self::GoesOn | Self::Restarted => None,
            Self::WentAlong => Some(format!(
                "the switch's uptime went along with its clock, by {jump} seconds. What it shows is not the time since \
                 the last restart any more"
            )),
            Self::StartsOver => Some(format!(
                "the switch's uptime starts over, as its clock went back by {} seconds, and it was not up for longer. \
                 A restart looks the same. After one, what was not saved to flash is lost",
                jump.unsigned_abs()
            )),
        }
    }
}

fn aftermath(left: Vec<Diff>) -> Aftermath {
    if left.is_empty() {
        Aftermath::Unchanged
    } else {
        Aftermath::LeftChanged(left)
    }
}

impl Switch {
    /// Reads the clock, and compares it with this computer's.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or does not tell the time.
    pub async fn clock(&mut self) -> Result<Clock> {
        Ok(self.look_at_clock().await?.clock)
    }

    /// Finds out what setting the clock would do. Only reads.
    ///
    /// # Errors
    ///
    /// When the switch cannot be read, or is another one than before.
    pub async fn plan_clock(&mut self, target: &Target) -> Result<ClockPlan> {
        let switch = self.recognize().await?;
        Ok(ClockPlan::new(switch, self.look_at_clock().await?, target))
    }

    /// Sets the clock, in UTC, and turns time servers off. Verifies that the clock is right, and that nothing else
    /// changed in its area. Not saved to flash.
    ///
    /// # Errors
    ///
    /// When this is another switch than before, or when an earlier run ended in the middle of a change. When the clock
    /// or its settings changed since the plan was made. When the switch refuses, ignores it, or changes something else.
    /// [`Error::aftermath`] says what is different then, as nothing is put back. [`Error::NotChecked`] means that the
    /// clock may be set.
    pub async fn set_clock(
        &mut self,
        plan: &ClockPlan,
        mut progress: impl FnMut(&str),
    ) -> Result<ClockSet> {
        let _lock = self.begin_writing().await?;
        self.check_still(plan.switch.mac).await?;
        // This also forgets what was lost in a restart. If the uptime goes along with the clock, it cannot be told
        // later that there was one.
        self.refuse_unfinished().await?;
        let before = self.look_at_clock().await?;
        let diffs = before.left_since(&plan.before);
        if !diffs.is_empty() {
            return Err(Error::Outdated { diffs });
        }
        let target = &plan.target;
        let mut set = ClockSet {
            switch: plan.switch.clone(),
            sent: false,
            before: before.clock.clone(),
            clock: before.clock.clone(),
            diffs: Vec::new(),
            notes: Vec::new(),
        };
        if plan.is_empty() {
            return Ok(set);
        }
        let logins = self.logins();
        let old_uptime = self.uptime_before(-before.off(target)).await?;
        // So that a login, if one is needed, does not come between taking the time and sending it.
        self.check_still(plan.switch.mac).await?;
        progress("setting the clock");
        // What is sent has whole seconds, and the switch begins one with it.
        sleep(target.until_next_second()).await;
        // Once, as it would be late the second time.
        let failure = match self.send(&Request::clock(&target.text())).await {
            Ok(_) => None,
            Err(failure) if !failure.sent => return Err(failure.error),
            Err(failure) => Some(failure.error),
        };
        set.sent = true;
        let after = match self
            .read_clock_back(target, &before, failure.as_ref())
            .await
        {
            Ok(after) => after,
            Err(error) => return Err(self.clock_not_checked(plan, old_uptime, failure, error)),
        };
        let uptime = match self.uptime_after(old_uptime, after.is_at(target)).await {
            Ok(uptime) => uptime,
            Err(error) => {
                let note = format!("the uptime could not be read again: {}", error.chain());
                set.notes.push(note);
                Uptime::GoesOn
            }
        };
        // Whatever is different now, and also if that is an error.
        let changed = before.settings.diff(&after.settings);
        if let Err(error) = self.remember_clock(&changed, uptime, old_uptime) {
            set.notes.push(error.chain());
        }
        check_after(&before, &after, target, uptime, failure, &mut set)?;
        set.notes
            .extend(old_uptime.and_then(|old| uptime.note(old.jump)));
        if self.logins() > logins {
            set.notes
                .push("the session ended, and there was another login".to_owned());
        }
        Ok(set)
    }

    /// Reads the clock. Again if the answer took long, as it does not tell the time then.
    async fn look_at_clock(&mut self) -> Result<Reading> {
        let mut best = self.read_clock().await?;
        for _ in 1..LOOKS {
            if best.clock.uncertainty_s <= SLOW.as_secs_f64() / 2.0 + 0.5 {
                break;
            }
            let next = self.read_clock().await?;
            if next.clock.uncertainty_s < best.clock.uncertainty_s {
                best = next;
            }
        }
        Ok(best)
    }

    async fn read_clock(&mut self) -> Result<Reading> {
        let start = Instant::now();
        let value = self.read_value(Area::Time).await?;
        let took = start.elapsed();
        let local = crate::unix_time_f64() - took.as_secs_f64() / 2.0;
        Ok(Reading {
            clock: Clock::parse(&value, local, took.as_secs_f64())?,
            at: start + took / 2,
            settings: AreaSettings::new(Area::Time, &value),
        })
    }

    /// Reads the clock until it is as it was sent, or until that is not expected any more.
    ///
    /// The session may have ended, and the switch may not take logins for a moment. That has to do with the clock, and
    /// must not count as a wrong password. So there is no third login after two that were not taken.
    async fn read_clock_back(
        &mut self,
        target: &Target,
        before: &Reading,
        failure: Option<&Error>,
    ) -> Result<Reading> {
        let refused = matches!(failure, Some(Error::Api { .. } | Error::Forbidden { .. }));
        let limit = if refused {
            self.timing().settle
        } else {
            self.timing().read_back_limit
        };
        let start = Instant::now();
        let (logins, failed) = (self.logins(), self.failed_logins());
        let mut reads = 0;
        loop {
            match self.look_at_clock().await {
                Ok(reading) => {
                    reads += 1;
                    let is_over = start.elapsed() >= limit && reads >= READ_BACKS;
                    if is_over || reading.wrong(target, before).is_empty() {
                        return Ok(reading);
                    }
                }
                Err(error)
                    if error.is_temporary()
                        && start.elapsed() < self.timing().patience
                        && self.logins() - logins <= MOST_LOGINS
                        && self.failed_logins() - failed < MOST_FAILED_LOGINS
                        && !self.is_last_try() => {}
                Err(error) => return Err(error),
            }
            sleep(self.timing().read_back_poll).await;
        }
    }

    /// What to say when the clock could not be read again.
    fn clock_not_checked(
        &self,
        plan: &ClockPlan,
        old: Option<OldUptime>,
        failure: Option<Error>,
        error: Error,
    ) -> Error {
        // It may well have changed. Not being able to remember that is not worse than that. An uptime that is
        // remembered to have gone along only counts if it is what the switch shows.
        self.remember_clock(&plan.diffs, Uptime::WentAlong, old)
            .ok();
        match failure {
            Some(failure @ (Error::Api { .. } | Error::Forbidden { .. })) => {
                rejected(failure, Aftermath::Unknown(error.chain()))
            }
            _ => Error::NotChecked {
                what:
                    "the clock may be set or not, as it could not be read again. `clock` shows it"
                        .to_owned(),
                source: Box::new(error),
            },
        }
    }

    /// Remembers what is not in the flash, and what became of the uptime.
    fn remember_clock(&self, diffs: &[Diff], uptime: Uptime, old: Option<OldUptime>) -> Result<()> {
        if uptime == Uptime::Restarted {
            // What is running now is what is in the flash.
            return Ok(());
        }
        if !diffs.is_empty() {
            self.note_unsaved(|unsaved| diffs.iter().for_each(|diff| unsaved.add(diff)))?;
        }
        let old = old.filter(|_| matches!(uptime, Uptime::WentAlong | Uptime::StartsOver));
        match (self.store(), old) {
            (Some(store), Some(old)) => store.update(|memory| memory.uptime = Some(old.along)),
            _ => Ok(()),
        }
    }

    /// The uptime as the switch shows it. [`Switch::system`] has the real one.
    async fn shown_uptime(&mut self) -> Result<Option<u64>> {
        Ok(SystemInfo::parse(&self.read_value(Area::Status).await?).uptime_s)
    }

    /// The uptime before the clock is set, so that it jumps by so many seconds. `None` if the switch does not tell.
    async fn uptime_before(&mut self, jump: f64) -> Result<Option<OldUptime>> {
        let jump = jump.round() as i64;
        Ok(self.shown_uptime().await?.map(|shown| OldUptime {
            shown,
            at: Instant::now(),
            jump,
            along: self.known_uptime(shown).and_by(jump),
        }))
    }

    /// What became of it. `is_set` is whether the clock is as it was set.
    async fn uptime_after(&mut self, old: Option<OldUptime>, is_set: bool) -> Result<Uptime> {
        let (Some(old), Some(now)) = (old, self.shown_uptime().await?) else {
            return Ok(Uptime::GoesOn);
        };
        let usual = old.shown.saturating_add(old.at.elapsed().as_secs());
        let along = old.along.shown(crate::unix_time());
        Ok(Uptime::judge(now, usual, along, is_set))
    }

    /// What is known about an uptime that the switch shows.
    fn known_uptime(&self, shown: u64) -> MovedUptime {
        let now = crate::unix_time();
        let remembered = self.store().and_then(|store| store.load().ok()?.uptime);
        remembered
            .filter(|moved| moved.real(shown, now).is_some())
            .unwrap_or(MovedUptime {
                started: now.saturating_sub(shown),
                moved: 0,
            })
    }

    /// The seconds since the last restart, from an uptime that the switch shows.
    pub(crate) fn real_uptime(&self, shown: u64) -> u64 {
        let known = self.known_uptime(shown);
        known.real(shown, crate::unix_time()).unwrap_or(shown)
    }
}

/// An error for a request that the switch refused.
fn rejected(failure: Error, outcome: Aftermath) -> Error {
    match failure {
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

/// Judges what the clock and its settings are after it was set.
fn check_after(
    before: &Reading,
    after: &Reading,
    target: &Target,
    uptime: Uptime,
    failure: Option<Error>,
    set: &mut ClockSet,
) -> Result<()> {
    let outcome = || aftermath(after.left_since(before));
    if uptime == Uptime::Restarted {
        return Err(Error::Harm {
            what:
                "the switch restarted while its clock was set. What was not saved to flash is lost"
                    .to_owned(),
            outcome: outcome(),
        });
    }
    let wrong = after.wrong(target, before);
    match failure {
        Some(failure @ (Error::Api { .. } | Error::Forbidden { .. })) => {
            return Err(rejected(failure, outcome()));
        }
        Some(failure) if !wrong.is_empty() => return Err(failure.with_aftermath(outcome())),
        None if !wrong.is_empty() => {
            return Err(Error::NotApplied {
                wrong,
                outcome: outcome(),
            });
        }
        Some(failure) => set.notes.push(format!(
            "the clock is right, although there was an error: {}",
            failure.reason()
        )),
        None => {}
    }
    let sent = clock_settings().map(|(name, _)| name);
    let (meant, unasked): (Vec<_>, Vec<_>) = before
        .settings
        .diff(&after.settings)
        .into_iter()
        .partition(|diff| sent.contains(&diff.key.name.as_str()));
    if !unasked.is_empty() {
        return Err(Error::Unasked {
            diffs: unasked,
            outcome: outcome(),
        });
    }
    let ignored: Vec<_> = not_there(&after.settings)
        .map(|diff| diff.key.to_string())
        .collect();
    if !ignored.is_empty() {
        set.notes.push(format!(
            "the switch did not take {}, which only tells its web page how to show the zone",
            ignored.join(" and ")
        ));
    }
    set.clock = after.clock.clone();
    set.diffs = meant;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reading(value: &Value, at: Instant) -> Reading {
        Reading {
            clock: Clock::parse(value, 0.0, 0.2).unwrap(),
            at,
            settings: AreaSettings::new(Area::Time, value),
        }
    }

    fn area(time: &str, zone: &str) -> Value {
        json!({"manualTime": time, "sntpEnable": false, "sntpTimeZone": zone, "sntpServer": "",
            "timezone_state": 0, "timezone_idx": 0})
    }

    #[test]
    fn times_are_shown_in_utc() {
        for (time, text) in [
            (0, "1970-01-01 00:00:00"),
            (946_684_799, "1999-12-31 23:59:59"),
            (YEAR_2000, "2000-01-01 00:00:00"),
            (951_782_400, "2000-02-29 00:00:00"),
            (1_764_547_200, "2025-12-01 00:00:00"),
            (YEAR_2026, "2026-01-01 00:00:00"),
            (YEAR_2036, "2036-01-01 00:00:00"),
            (4_107_542_400, "2100-03-01 00:00:00"),
        ] {
            assert_eq!(utc(time), text);
        }
        // Whatever the switch says.
        assert!(!utc(u64::MAX / 2).is_empty());
    }

    #[test]
    fn times_are_read() {
        for (text, time) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-01-01T00:00:00+00:00", YEAR_2000),
            ("2000-02-29T00:00:00+00:00", 951_782_400),
            ("2026-01-01T08:00:00+08:00", YEAR_2026),
            ("2025-12-31T19:30:00-04:30", YEAR_2026),
            ("2036-01-01T00:00:00-00:00", YEAR_2036),
        ] {
            assert_eq!(parse_time(text), Some(time), "{text}");
        }
        for time in [0, 951_782_399, 951_868_800, YEAR_2026 - 1, 4_107_542_400] {
            assert_eq!(parse_time(&as_sent(time)), Some(time));
        }
        for text in [
            "",
            "2026-01-01",
            "2026-01-01T00:00:00",
            "2026-01-01 00:00:00+00:00",
            "2026-01-01T00:00:00+0000",
            "2026-01-01T00:00:00+00:00 ",
            "2026-01-01T00:00:00*00:00",
            "2026-01-01T00:00:00+15:00",
            "2026-01-01T00:00:00+00:60",
            "2026-01-01T00:00:00+1:000",
            "2026-01-01T00:00:00+1:x:2",
            "2026-01-01T00:00:00+01:0",
            "2026-01-01T00:00:00++1:00",
            "2026-02-29T00:00:00+00:00",
            "2026-13-01T00:00:00+00:00",
            "2026-00-01T00:00:00+00:00",
            "2026-01-00T00:00:00+00:00",
            "2026-01-01T24:00:00+00:00",
            "2026-01-01T00:60:00+00:00",
            "1969-12-31T23:59:59+00:00",
            "1970-01-01T00:00:00+00:01",
            "0000-01-01T00:00:00+00:00",
            "2026-01-+1T00:00:00+00:00",
            "2026-01-01T00:00:0\u{e9}00:00",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            assert_eq!(parse_time(text), None, "{text}");
        }
    }

    #[test]
    fn clocks_are_compared_as_well_as_that_can_be_told() {
        let clock = |text: &str, local: f64, seconds: f64| {
            Clock::parse(&area(text, "+08:00"), local, seconds).unwrap()
        };
        let there = YEAR_2026 as f64;
        let right = clock("2026-01-01T08:00:10+08:00", there + 10.5, 0.2);
        assert_eq!((right.ahead_s, right.uncertainty_s), (0.0, 0.6));
        assert!(right.is_set);
        assert_eq!(right.zone.as_deref(), Some("+08:00"));
        assert_eq!(right.sntp, Some(false));
        let behind = clock("2000-01-02T00:00:00+00:00", there, 4.0);
        assert!(!behind.is_set);
        assert_eq!(
            behind.ahead_s,
            YEAR_2000 as f64 + 86400.0 + 0.5 - YEAR_2026 as f64
        );
        assert_eq!(behind.uncertainty_s, 2.5);
        for odd in [
            json!({}),
            json!({"manualTime": ""}),
            json!({"manualTime": "soon\nNothing was changed"}),
        ] {
            let error = Clock::parse(&odd, 0.0, 0.0).unwrap_err().to_string();
            assert!(
                error.contains("manualTime") && !error.contains('\n'),
                "{error}"
            );
        }
        assert_eq!(certain(5.0, 2.0), 3.0);
        assert_eq!(certain(-5.0, 2.0), -3.0);
        assert_eq!(certain(-1.0, 2.0), 0.0);
    }

    #[test]
    fn a_computer_whose_clock_is_wrong_sets_no_clocks() {
        for wrong in [0.0, YEAR_2000 as f64 + 5.0, YEAR_2026 as f64 - 1.0] {
            let error = Target::of_computer(wrong).unwrap_err().to_string();
            assert!(error.contains("this computer's clock"), "{error}");
        }
        assert!(Target::of_computer(YEAR_2026 as f64).is_ok());
        assert!(Target::now().is_ok());
        for (time, good) in [
            (YEAR_2000 - 1, false),
            (YEAR_2000, true),
            (YEAR_2036 - 1, true),
            (YEAR_2036, false),
            (u64::MAX, false),
        ] {
            assert_eq!(Target::at(time).is_ok(), good, "{time}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn targets_go_on() {
        let target = Target::at(YEAR_2026).unwrap();
        assert_eq!(target.text(), "2026-01-01T00:00:00+00:00");
        sleep(Duration::from_millis(1400)).await;
        assert_eq!(target.text(), "2026-01-01T00:00:01+00:00");
        sleep(Duration::from_millis(200)).await;
        assert_eq!(target.text(), "2026-01-01T00:00:02+00:00");
        sleep(Duration::from_secs(3600)).await;
        assert_eq!(target.text(), "2026-01-01T01:00:02+00:00");
    }

    #[tokio::test(start_paused = true)]
    async fn clocks_that_are_not_set_are_noticed() {
        let target = Target::at(YEAR_2026).unwrap();
        sleep(Duration::from_secs(10)).await;
        let at = |second: u64| {
            let time = format!("2026-01-01T00:00:{second:02}+00:00");
            reading(&area(&time, "+00:00"), Instant::now())
        };
        let before = reading(&area("2000-01-01T00:00:00+00:00", "+00:00"), Instant::now());
        let wrong = |reading: &Reading| reading.wrong(&target, &before);
        for (second, good) in [(5, false), (6, true), (10, true), (13, true), (14, false)] {
            assert_eq!(wrong(&at(second)).is_empty(), good, "{second}");
        }
        assert_eq!(
            wrong(&at(0))[0].to_string(),
            "time.manualTime: \"2026-01-01T00:00:10+00:00\" -> \"2026-01-01T00:00:00+00:00\""
        );
        // The right time in another zone.
        let zone = reading(&area("2026-01-01T01:00:10+01:00", "+01:00"), Instant::now());
        assert_eq!(
            wrong(&zone)[0].to_string(),
            "time.sntpTimeZone: \"+00:00\" -> \"+01:00\""
        );
    }

    /// What is close enough after a large correction can be what there was before a small one.
    #[tokio::test(start_paused = true)]
    async fn small_corrections_have_to_show() {
        let target = Target::at(YEAR_2026 + 100).unwrap();
        let start = Instant::now();
        // Readings of a clock that is `ahead` of the target, after so many milliseconds.
        let look = |ahead: f64, millis: u64| {
            let at = start + Duration::from_millis(millis);
            let time = as_sent((target.when(at) + ahead).floor() as u64);
            reading(&area(&time, "+00:00"), at)
        };
        for ahead in [-3.4, -2.6, -2.1, 2.1, 2.6, 3.4] {
            for first in (0..1000).step_by(50) {
                let before = look(ahead, first);
                if before.off(&target).abs() <= RIGHT {
                    continue;
                }
                for later in (1000..4000).step_by(50) {
                    let ignored = look(ahead, later);
                    assert!(
                        !ignored.wrong(&target, &before).is_empty(),
                        "{ahead} {first} {later}"
                    );
                }
                // It is set at the beginning of a second, and then looked at, which takes a moment.
                for later in [1110, 1200, 1500, 2110] {
                    let set = look(-0.005, later);
                    assert!(
                        set.wrong(&target, &before).is_empty(),
                        "{ahead} {first} {later}"
                    );
                }
                // The other way is not where it was sent to.
                assert!(!look(ahead * 2.0, 1110).wrong(&target, &before).is_empty());
            }
        }
        // One that is right does not have to jump. Only its zone was wrong.
        let before = look(0.2, 0);
        assert!(look(0.2, 1000).wrong(&target, &before).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn times_are_sent_when_a_second_begins() {
        let target = Target::at(YEAR_2026).unwrap();
        assert_eq!(target.until_next_second(), Duration::ZERO);
        sleep(Duration::from_millis(300)).await;
        let left = target.until_next_second().as_secs_f64();
        assert!((left - 0.7).abs() < 0.01, "{left}");
        sleep(target.until_next_second()).await;
        assert_eq!(target.text(), "2026-01-01T00:00:01+00:00");
    }

    #[tokio::test(start_paused = true)]
    async fn clocks_that_go_on_do_not_differ() {
        let first = reading(&area("2000-01-01T00:00:10+00:00", "+00:00"), Instant::now());
        sleep(Duration::from_secs(20)).await;
        let later = |time: &str| {
            let later = reading(&area(time, "+00:00"), Instant::now());
            let left: Vec<_> = later.left_since(&first);
            left.len()
        };
        assert_eq!(later("2000-01-01T00:00:30+00:00"), 0);
        assert_eq!(later("2000-01-01T00:00:31+00:00"), 0);
        assert_eq!(later("2000-01-01T00:00:34+00:00"), 1);
        assert_eq!(later("2000-01-01T00:00:10+00:00"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn plans_tell_what_changes_along_with_the_clock() {
        let switch = Identity {
            key: "switch".to_owned(),
            route: String::new(),
            model: None,
            name: None,
            mac: None,
            firmware: None,
        };
        let target = Target::at(YEAR_2026).unwrap();
        let plan =
            |value: Value| ClockPlan::new(switch.clone(), reading(&value, Instant::now()), &target);
        // How the web page shows the zone is no reason to set a clock.
        let right = plan(area("2026-01-01T00:00:00+00:00", "+00:00"));
        assert!(right.is_empty() && right.notes.is_empty());
        assert_eq!(right.diffs[0].to_string(), "time.timezone_state: 0 -> 1");
        assert_eq!(right.diffs.len(), 1);

        let unset = plan(area("2000-01-01T00:00:00+00:00", "+00:00"));
        assert!(!unset.is_empty());
        assert_eq!(unset.risk, Risk::Inert);
        assert_eq!(unset.time, "2026-01-01T00:00:00+00:00");
        assert!(unset.notes.len() == 1 && unset.notes[0].contains("sessions"));

        let zone = plan(area("2026-01-01T08:00:00+08:00", "+08:00"));
        assert!(!zone.is_empty());
        assert_eq!(
            zone.diffs[0].to_string(),
            "time.sntpTimeZone: \"+08:00\" -> \"+00:00\""
        );
        assert!(zone.notes.len() == 1 && zone.notes[0].contains("from +08:00"));

        let mut value = area("2026-01-01T00:00:00+00:00", "+00:00");
        value["sntpEnable"] = json!(true);
        let servers = plan(value);
        assert!(!servers.is_empty());
        assert!(servers.notes.len() == 1 && servers.notes[0].contains("SNTP"));

        let ahead = plan(area("2030-01-01T00:00:00+00:00", "+00:00"));
        assert!(ahead.notes[1].contains("goes back"), "{:?}", ahead.notes);
    }

    #[test]
    fn a_clock_that_jumps_is_not_a_restart() {
        let years = YEAR_2026 - YEAR_2000;
        let judge = |now, usual, along| Uptime::judge(now, usual, along, true);
        assert_eq!(judge(1002, 1002, years + 1002), Uptime::GoesOn);
        assert_eq!(judge(1040, 1002, years + 1002), Uptime::GoesOn);
        assert_eq!(judge(years + 1001, 1002, years + 1002), Uptime::WentAlong);
        // Back again.
        assert_eq!(judge(1002, years + 1002, 1002), Uptime::WentAlong);
        assert_eq!(judge(5, 1060, years + 1060), Uptime::Restarted);
        assert_eq!(judge(5, 100_060, 96_460), Uptime::Restarted);
        assert_eq!(judge(9000, 1002, years + 1002), Uptime::GoesOn);
        assert!(Uptime::GoesOn.note(5).is_none());
        let note = Uptime::WentAlong.note(-5).unwrap();
        assert!(note.contains("by -5 seconds"), "{note}");
    }

    /// It does not get less than 0.
    #[test]
    fn an_uptime_that_starts_over_with_the_clock_is_not_a_restart() {
        let judge = |now, is_set| Uptime::judge(now, 1002, 0, is_set);
        assert_eq!(judge(0, true), Uptime::StartsOver);
        assert_eq!(judge(1002, true), Uptime::GoesOn);
        // The clock was lost, and the uptime started over for the same reason.
        assert_eq!(judge(0, false), Uptime::Restarted);
        assert_eq!(judge(400, true), Uptime::Restarted);
        let note = judge(0, true).note(-3600).unwrap();
        assert!(note.contains("went back by 3600 seconds"), "{note}");
    }
}
