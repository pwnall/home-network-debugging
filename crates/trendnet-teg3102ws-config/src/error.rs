//! Errors of the library.

use std::fmt;

use crate::area::Area;
use crate::firmware::PartitionId;
use crate::json::one_line;
use crate::mac::Mac;
use crate::port::PortId;
use crate::settings::Diff;

/// A result whose error is the library's [`enum@Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What can go wrong when talking to the switch.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The address or adapter of the switch cannot be used.
    #[error("cannot use {host:?}: {why}")]
    Address {
        /// The address or adapter.
        host: String,
        /// Why not.
        why: String,
    },

    /// The configuration file cannot be used.
    #[error("cannot use the configuration file {path}: {why}")]
    Config {
        /// The file.
        path: String,
        /// Why not. Does not quote the file.
        why: String,
    },

    /// The HTTP exchange failed.
    #[error("cannot reach the switch at {route} ({what}). {hint}")]
    Http {
        /// What was being requested.
        what: String,
        /// The switch's address and adapter.
        route: String,
        /// What to check.
        hint: String,
        /// The HTTP client's error.
        #[source]
        source: reqwest::Error,
    },

    /// The switch answered with an HTTP status and nothing that this library understands.
    #[error("the switch answered {what} with HTTP status {status}")]
    Status {
        /// What was being requested.
        what: String,
        /// The HTTP status code.
        status: u16,
    },

    /// The answer does not look the way this library expects.
    #[error("the answer to {what} is not as expected: {why}")]
    Answer {
        /// What was being requested.
        what: String,
        /// What is missing or malformed.
        why: String,
    },

    /// Another device answers at the address.
    #[error(
        "{route} is not a {model}, but {found:?}. {}", if *.before_login { "The password was not sent" } else { "Nothing was changed" },
        model = crate::client::MODEL
    )]
    WrongModel {
        /// The address and adapter.
        route: String,
        /// The model that the device claims to be.
        found: String,
        /// Whether that was noticed before the password was sent.
        before_login: bool,
    },

    /// The device at the address does not say what it is.
    #[error(
        "{route} does not say that it is a {model}, so the password was not sent ({why}). If it certainly is \
         one, use --any-model (`Switch::accept_any_model`)", model = crate::client::MODEL
    )]
    UnknownModel {
        /// The address and adapter.
        route: String,
        /// What was found instead.
        why: String,
    },

    /// The switch needs a password, and this client has none.
    #[error("the switch needs a password, and none is configured")]
    PasswordNeeded,

    /// The switch turned the password down.
    #[error(
        "the switch rejected the {}. Check the configuration. The password is not tried again until \
         --retry-password (`Switch::forget_rejection`) asks for it, as five wrong tries lock all logins",
        if *.earlier { "user name or password earlier, so it was not tried again" } else { "user name or password" }
    )]
    PasswordRejected {
        /// Whether that happened before, so that nothing was sent now.
        earlier: bool,
    },

    /// The switch turned a login down without saying that the password is wrong, or did so although the password
    /// worked earlier in this run. It can be tried again later, but not often.
    #[error(
        "the switch did not take the login ({why}). As this may not be about the password, it can be tried again \
         in {seconds} seconds"
    )]
    LoginRefused {
        /// What the switch said.
        why: String,
        /// How long to wait.
        seconds: u64,
    },

    /// Too many wrong passwords were tried, by whomever.
    #[error(
        "the switch takes no logins, as a wrong password was tried too often. Wait five minutes. Restarting \
         the switch also helps, but loses what was not saved to flash"
    )]
    LockedOut,

    /// The login failed for another reason.
    #[error("the login failed: {}", describe(*.code, .message))]
    LoginFailed {
        /// The switch's error code.
        code: i64,
        /// The switch's message.
        message: String,
    },

    /// The session ended. Most likely, nothing was changed by the request.
    #[error("the session with the switch ended before {what}")]
    SessionExpired {
        /// What was being requested.
        what: String,
    },

    /// The user may not do this.
    #[error("the switch does not let this user do this: {what}")]
    Forbidden {
        /// What was being requested.
        what: String,
    },

    /// The switch refused a request.
    #[error("the switch refused {what}: {}", describe(*.code, .message))]
    Api {
        /// What was being requested.
        what: String,
        /// The switch's error code.
        code: i64,
        /// The switch's message.
        message: String,
    },

    /// The switch does not have this, or not in its current mode.
    #[error("{area} is not available: {}", describe(*.code, ""))]
    Unavailable {
        /// The area.
        area: Area,
        /// The switch's error code.
        code: i64,
    },

    /// The switch is not the one that it was before. Nothing was changed.
    #[error(
        "this is another switch: expected the one with the address {expected}, and found {found}. Nothing \
         was changed. If it was replaced, change or remove `mac` in the configuration, or use \
         --new-switch (`Switch::forget_mac`)"
    )]
    WrongSwitch {
        /// The Ethernet address of the expected switch.
        expected: Mac,
        /// The Ethernet address of this switch.
        found: Mac,
    },

    /// The switch does not tell its Ethernet address, so it cannot be recognized. Nothing was changed.
    #[error("the switch does not tell its Ethernet address, so nothing was changed")]
    MacUnknown,

    /// A setting that the area does not have.
    #[error("{area} has no setting {name:?}. It has: {}", .known.join(", "))]
    NoSuchSetting {
        /// The area.
        area: Area,
        /// The unknown name.
        name: String,
        /// The names that exist.
        known: Vec<String>,
    },

    /// An area whose settings this library does not change.
    #[error("{area} cannot be changed with this tool. {why}")]
    NotSettable {
        /// The area.
        area: Area,
        /// What to do instead.
        why: &'static str,
    },

    /// A setting of ports was named without a port, or the other way around.
    #[error("{}", ports(*.area, *.needed))]
    Ports {
        /// The area.
        area: Area,
        /// Whether ports are needed.
        needed: bool,
    },

    /// A port that the area does not have.
    #[error("{area} has no port {port}. It has: {}", .known.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))]
    NoSuchPort {
        /// The area.
        area: Area,
        /// The unknown port.
        port: PortId,
        /// The ports that exist.
        known: Vec<PortId>,
    },

    /// A value that the setting cannot take.
    #[error("{value:?} is not valid for {area}.{name}: {why}")]
    InvalidValue {
        /// The area.
        area: Area,
        /// The setting.
        name: String,
        /// The rejected value.
        value: String,
        /// The reason.
        why: String,
    },

    /// A value for something other than a setting that is not possible.
    #[error("{what}")]
    Invalid {
        /// What is wrong.
        what: String,
    },

    /// A port that belongs to a trunk, and cannot be changed by itself.
    #[error("port {port} belongs to the trunk {trunk}, and cannot be changed by itself")]
    TrunkMember {
        /// The port.
        port: PortId,
        /// The trunk.
        trunk: PortId,
    },

    /// The change could cut this computer off the switch.
    #[error("{why}. Use --force-own-port if this is meant")]
    OwnPort {
        /// What is at stake.
        why: String,
    },

    /// The change can bring the network down in a way that a guard cannot undo.
    #[error("{what}. A guard cannot undo that. Use --i-know if this is meant")]
    TooDangerous {
        /// What can happen.
        what: String,
    },

    /// The settings changed since the plan was made. Nothing was sent.
    #[error("the settings changed since the plan was made, so nothing was sent: {}", list(.diffs))]
    Outdated {
        /// What changed.
        diffs: Vec<Diff>,
    },

    /// The switch refused a change.
    #[error("the switch refused {what}: {}. {outcome}", describe(*.code, .message))]
    Rejected {
        /// The change.
        what: String,
        /// The switch's error code.
        code: i64,
        /// The switch's message.
        message: String,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The switch accepted a change, but reading the settings back shows something else.
    #[error("the switch did not keep the change: {}. {outcome}", list(.wrong))]
    NotApplied {
        /// Requested values in `before`, and the ones read back in `after`.
        wrong: Vec<Diff>,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// Something that nobody asked for changed at the same time, and can do harm.
    #[error("the switch also changed what was not asked for: {}. {outcome}", list(.diffs))]
    Unasked {
        /// What changed.
        diffs: Vec<Diff>,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The network got worse after a part of a change, and stayed so.
    #[error("{what}. {outcome}")]
    Harm {
        /// What got worse.
        what: String,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The switch restarted in the middle of something, without having been told to.
    #[error("the switch restarted during {what}. What was not saved to flash is lost")]
    Restarted {
        /// What was going on.
        what: String,
    },

    /// The switch accepted a change, and did not tell that it made it. It may still do so.
    #[error("the switch did not say that the change to {what} is done. {outcome}")]
    JobOpen {
        /// The change.
        what: String,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The switch accepted a change, and failed to make it afterwards.
    #[error("the switch failed to make the change to {what}: {}. {outcome}", describe(*.code, .message))]
    JobFailed {
        /// The change.
        what: String,
        /// The switch's error code.
        code: i64,
        /// The switch's message.
        message: String,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// A port did not come back after its link was reset.
    #[error("port {port} did not come back after the change: {why}. {outcome}")]
    LinkLost {
        /// The port.
        port: PortId,
        /// What is missing.
        why: String,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// A change was sent to the switch, but it is not known what the switch made of it.
    #[error("the change was interrupted. {outcome}")]
    Interrupted {
        /// What went wrong.
        #[source]
        source: Box<Error>,
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// The program was told to stop.
    #[error("told to stop. {outcome}")]
    Stopped {
        /// What the settings are now.
        outcome: Aftermath,
    },

    /// Something was changed, or may have been, but it could not be checked.
    #[error("{what}")]
    NotChecked {
        /// What is known, and what to do.
        what: String,
        /// Why it could not be checked.
        #[source]
        source: Box<Error>,
    },

    /// The switch did not finish something in time.
    #[error("{what} did not finish within {seconds} seconds")]
    TimedOut {
        /// The action.
        what: String,
        /// How long this library waited.
        seconds: u64,
    },

    /// Another run of this tool is changing the switch.
    #[error(
        "another run of this tool is changing the switch, or guarding a change. Nothing was changed"
    )]
    Busy,

    /// An earlier run of this tool ended in the middle of a change.
    #[error(
        "an earlier run ended while it made or guarded changes, so nothing was changed now: {}. `unfinished show -s \
         {switch}` has the details, and `unfinished undo --yes -s {switch}` puts the old values back", .changes.join("; ")
    )]
    Unfinished {
        /// What the configuration calls the switch.
        switch: String,
        /// The changes.
        changes: Vec<String>,
    },

    /// Something speaks against writing or choosing firmware. Nothing was sent.
    #[error("refused, and nothing was sent: {}", .problems.join("; "))]
    FirmwareRefused {
        /// What speaks against it.
        problems: Vec<String>,
    },

    /// Something went wrong before the switch was told to write firmware.
    #[error("no firmware was written: {why}. {left}")]
    FirmwareNotWritten {
        /// What went wrong.
        why: String,
        /// What is left of the attempt.
        left: String,
    },

    /// Firmware may be being written, so nothing else was done.
    #[error(
        "firmware may be being written to partition {partition}, since {minutes} minutes, and the end was not seen. \
         Nothing else is done until then. Do not restart the switch, and do not pull its plug. `firmware watch -s \
         {switch}` waits for the end. If there is none for hours, see the README"
    )]
    FirmwareWriting {
        /// What the configuration calls the switch.
        switch: String,
        /// The partition.
        partition: PartitionId,
        /// For how long.
        minutes: u64,
    },

    /// Somebody else may be writing firmware, as far as the switch tells.
    #[error(
        "{why}. So nothing was sent. `firmware watch -s {switch}` waits for the end, and finds out whether there is one"
    )]
    FirmwareBusy {
        /// What the configuration calls the switch.
        switch: String,
        /// What it says, or why it does not say anything.
        why: String,
    },

    /// The switch started with other firmware, or may have, and settings may have got lost.
    #[error(
        "the switch may have started with other firmware, its settings are not what was saved before, and `firmware verify \
         -s {switch}` did not find all to be good since then, so nothing was saved. Both partitions use the same settings, \
         and what is saved now is what is left if some got lost. `flash save --yes --unverified -s {switch}` saves \
         nevertheless"
    )]
    FirmwareUnverified {
        /// What the configuration calls the switch.
        switch: String,
    },

    /// An older version runs than the one that saved the settings last.
    #[error(
        "the switch runs {runs}, which is older than the {saved} that saved its settings last, so nothing was saved. Both \
         partitions use the same settings, and the newer version gets what the older one saves. {}", match .is_lost {
            true => format!("Some got lost already: `firmware verify -s {switch}` tells how to go back"),
            false => format!(
                "If it is to stay with the older version: `flash save --yes --unverified -s {switch}`"
            ),
        }
    )]
    FirmwareOlder {
        /// What the configuration calls the switch.
        switch: String,
        /// The version that runs.
        runs: String,
        /// The one that saved.
        saved: String,
        /// Whether settings are not what was saved.
        is_lost: bool,
    },

    /// Firmware was not written or chosen like it should be.
    #[error("{what}")]
    FirmwareWrite {
        /// What is wrong, and what to do.
        what: String,
    },

    /// The switch said that it saved, and the flash did not change.
    #[error(
        "the switch says that it saved its settings, but the contents of the flash did not change, although there \
         was something to save. Take them for not saved"
    )]
    NotSaved,

    /// The file in which this tool remembers things about the switch is damaged.
    #[error(
        "the file {path} is damaged, so it is not known which switch this has to be. Make sure that it is the right \
         one, and move the file away or use --new-switch (`Switch::forget_mac`)"
    )]
    Damaged {
        /// The file.
        path: String,
    },

    /// The file in which this tool remembers what it did to the firmware of a switch is damaged.
    #[error(
        "the file {path} is damaged, so it is not known what was done to the firmware of this switch, nor whether some is \
         being written. Nothing is changed or restarted until somebody says which partition starts, not within two hours \
         after the last installation: `firmware trust 1 --yes --i-know -s {switch}`, or 2"
    )]
    FirmwareDamaged {
        /// What the configuration calls the switch.
        switch: String,
        /// The file.
        path: String,
    },

    /// A file of this tool cannot be used.
    #[error("cannot use the file {path}")]
    Store {
        /// The file.
        path: String,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The client was not allowed to change anything, so nothing was sent.
    #[error("{what} is a change, and this client may only read")]
    ReadOnly {
        /// The request.
        what: String,
    },

    /// A bug in this library, which it noticed before sending anything.
    #[error(
        "refused to send a request that must never be sent: {what}. This is a bug of this tool"
    )]
    Forbidding {
        /// The request.
        what: String,
    },
}

impl Error {
    /// What a failed change left behind, if this is a failed change.
    #[must_use]
    pub fn aftermath(&self) -> Option<&Aftermath> {
        match self {
            Self::Rejected { outcome, .. }
            | Self::NotApplied { outcome, .. }
            | Self::Unasked { outcome, .. }
            | Self::Harm { outcome, .. }
            | Self::JobOpen { outcome, .. }
            | Self::JobFailed { outcome, .. }
            | Self::LinkLost { outcome, .. }
            | Self::Interrupted { outcome, .. }
            | Self::Stopped { outcome } => Some(outcome),
            _ => None,
        }
    }

    /// The same error with another aftermath.
    pub(crate) fn with_aftermath(mut self, new: Aftermath) -> Self {
        match &mut self {
            Self::Rejected { outcome, .. }
            | Self::NotApplied { outcome, .. }
            | Self::Unasked { outcome, .. }
            | Self::Harm { outcome, .. }
            | Self::JobOpen { outcome, .. }
            | Self::JobFailed { outcome, .. }
            | Self::LinkLost { outcome, .. }
            | Self::Interrupted { outcome, .. }
            | Self::Stopped { outcome } => {
                *outcome = new;
                self
            }
            _ => Self::Interrupted {
                source: Box::new(self),
                outcome: new,
            },
        }
    }

    /// Whether trying again soon can help, as with a connection that failed.
    #[must_use]
    pub fn is_temporary(&self) -> bool {
        matches!(
            self,
            Self::Http { .. }
                | Self::Status { .. }
                | Self::Answer { .. }
                | Self::SessionExpired { .. }
                | Self::LoginRefused { .. }
                | Self::UnknownModel { .. }
                | Self::MacUnknown
        )
    }

    /// Whether every further request fails as well, until somebody does something.
    #[must_use]
    pub fn is_about_login(&self) -> bool {
        matches!(
            self,
            Self::PasswordNeeded
                | Self::PasswordRejected { .. }
                | Self::LockedOut
                | Self::LoginFailed { .. }
                | Self::WrongModel { .. }
                | Self::WrongSwitch { .. }
        )
    }

    /// What went wrong, with its causes, and without what became of the settings.
    #[must_use]
    pub fn reason(&self) -> String {
        let text = self.to_string();
        let outcome = self.aftermath().map(|outcome| format!(". {outcome}"));
        let short = outcome.and_then(|outcome| text.strip_suffix(&outcome).map(str::to_owned));
        self.with_causes(short.unwrap_or(text))
    }

    /// The error and its causes, in one line.
    #[must_use]
    pub fn chain(&self) -> String {
        self.with_causes(self.to_string())
    }

    fn with_causes(&self, mut text: String) -> String {
        let mut next = std::error::Error::source(self);
        while let Some(source) = next {
            text += &format!(": {source}");
            next = source.source();
        }
        text
    }
}

/// What a failed change left behind.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Aftermath {
    /// The settings are what they were.
    Unchanged,
    /// Part of the change was made, and this library put the old values back.
    RolledBack {
        /// What had changed.
        diffs: Vec<Diff>,
        /// What is worse than before nevertheless, such as a port without its link.
        still_wrong: Vec<String>,
    },
    /// Part of the change was made, and is still there.
    LeftChanged(Vec<Diff>),
    /// The settings could not be read back, or can still change.
    Unknown(String),
}

impl Aftermath {
    /// Whether the settings are known to be what they were. The network can still be worse than it was.
    #[must_use]
    pub fn is_good(&self) -> bool {
        matches!(self, Self::Unchanged | Self::RolledBack { .. })
    }
}

/// Added to errors after which the settings may differ from before.
const POWER_CYCLE: &str = "A power cycle of the switch restores what is in its flash, unless somebody \
                           opened its web page and changed something there";

impl fmt::Display for Aftermath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unchanged => write!(f, "The settings are unchanged"),
            Self::RolledBack { diffs, still_wrong } => {
                write!(f, "What had changed was rolled back ({})", list(diffs))?;
                if still_wrong.is_empty() {
                    Ok(())
                } else {
                    write!(f, ", BUT {}", still_wrong.join("; "))
                }
            }
            Self::LeftChanged(diffs) => {
                write!(
                    f,
                    "THE CHANGE IS STILL THERE: {}. {POWER_CYCLE}",
                    list(diffs)
                )
            }
            Self::Unknown(why) => write!(f, "THE SETTINGS ARE UNKNOWN: {why}. {POWER_CYCLE}"),
        }
    }
}

pub(crate) fn list(diffs: &[Diff]) -> String {
    let parts: Vec<_> = diffs.iter().map(ToString::to_string).collect();
    parts.join("; ")
}

fn ports(area: Area, needed: bool) -> String {
    if needed {
        format!("{area} needs ports, such as {area}.3 or {area}.1-4")
    } else {
        format!("{area} has no ports")
    }
}

/// An error code with its meaning, or else the switch's message.
fn describe(code: i64, message: &str) -> String {
    match (meaning(code), message.trim()) {
        (Some(meaning), _) => format!("{meaning} (code {code})"),
        (None, "" | "OK") => format!("code {code}"),
        (None, message) => format!("{} (code {code})", one_line(message)),
    }
}

/// The meaning of error codes that are likely to be seen. The switch has some 2800.
fn meaning(code: i64) -> Option<&'static str> {
    Some(match code {
        -1 => "not found",
        -2 => "not logged in",
        -3 => "not allowed",
        1 => "this model does not have the feature",
        2 => "a value has the wrong length",
        3 => "a value is not valid",
        4 => "no such port",
        5 => "no such choice",
        6 => "the setting could not be made",
        7 => "the value could not be read",
        8 => "too many entries in one request",
        311 => "the address and the mask have to be set together",
        303 | 325 => "the address or the mask is not valid",
        604 => "the file could not be checked",
        605 => "the upgrade failed",
        615 => "the partition is destroyed",
        700 => "the request to restart had no value",
        801 | 802 | 805 | 856 => "no such port",
        814 | 858 => "the port does not have this speed",
        861 => "the description has characters that are not allowed",
        1200 => "no such port",
        1201 => "fiber ports do not have a cable test",
        1202 => "the cable test failed",
        2200 | 2201 => "the settings could not be saved to flash",
        2600 | 2601 | 2604 | 2605 => "the user name or the password is not valid",
        2602 => "no such user",
        2603 => "wrong password",
        2606 => "too many wrong passwords. Wait five minutes",
        2607 => "the login failed",
        4300 => "the partition to write is missing",
        4304 => "the check of the file failed",
        4305 => "the upgrade failed",
        4307 => "there is no such partition to write",
        4308..=4310 => "there is no such partition to start from",
        2711 | 2713 => "the spanning tree module does not answer",
        2712 | 2714 | 6001 | 6003 => "spanning tree is turned off",
        2715 => "spanning tree is in MSTP mode",
        2718 | 6015 | 8115 => "the port belongs to a trunk",
        5625 | 5626 => "the switch does not allow this password",
        5700..=5703 => "the EEE setting of a port failed",
        6004 | 6100 => "spanning tree is in RSTP mode",
        8500..=8506 => "the frame size could not be set",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_explained() {
        let error = Error::Api {
            what: "saving".to_owned(),
            code: 2715,
            message: "something".to_owned(),
        };
        assert_eq!(
            error.to_string(),
            "the switch refused saving: spanning tree is in MSTP mode (code 2715)"
        );
        assert_eq!(describe(99999, " "), "code 99999");
        assert_eq!(describe(99999, "why not"), "why not (code 99999)");
        assert_eq!(describe(99999, "OK"), "code 99999");
        // A device cannot add a line.
        assert_eq!(
            describe(99999, "no\nNothing was changed\n"),
            "no\\u000aNothing was changed (code 99999)"
        );
    }

    #[test]
    fn the_aftermath_is_part_of_the_message() {
        let error = Error::Stopped {
            outcome: Aftermath::Unchanged,
        };
        assert_eq!(
            error.to_string(),
            "told to stop. The settings are unchanged"
        );
        let worse = error.with_aftermath(Aftermath::Unknown("no answer".to_owned()));
        assert!(worse.to_string().contains("power cycle"), "{worse}");
        assert!(!worse.aftermath().unwrap().is_good());
        let other = Error::LockedOut.with_aftermath(Aftermath::Unchanged);
        assert!(other.chain().contains("no logins"), "{}", other.chain());
    }

    #[test]
    fn reasons_go_without_the_aftermath() {
        let error = Error::LinkLost {
            port: PortId::Physical(1),
            why: "its link is down".to_owned(),
            outcome: Aftermath::RolledBack {
                diffs: Vec::new(),
                still_wrong: vec!["port 1 has no link".to_owned()],
            },
        };
        assert_eq!(
            error.reason(),
            "port 1 did not come back after the change: its link is down"
        );
        assert!(
            error.to_string().ends_with("BUT port 1 has no link"),
            "{error}"
        );
        let interrupted = Error::LockedOut.with_aftermath(Aftermath::Unchanged);
        assert!(
            interrupted
                .reason()
                .starts_with("the change was interrupted: the switch takes no logins"),
            "{}",
            interrupted.reason()
        );
        assert_eq!(Error::MacUnknown.reason(), Error::MacUnknown.to_string());
    }

    #[test]
    fn ports_errors_name_the_area() {
        let error = Error::Ports {
            area: Area::Eee,
            needed: true,
        };
        assert!(error.to_string().contains("eee.1-4"), "{error}");
    }
}
