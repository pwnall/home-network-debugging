//! The switch's log.

use serde::Serialize;
use serde_json::Value;

use crate::area::Area;
use crate::json::Lenient;

/// Which log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogKind {
    /// The one that starts at each restart.
    Ram,
    /// The one that survives a restart.
    Flash,
}

impl LogKind {
    pub(crate) const fn area(self) -> Area {
        match self {
            Self::Ram => Area::LogRam,
            Self::Flash => Area::LogFlash,
        }
    }
}

/// A line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogEntry {
    /// The line's number.
    pub index: Option<u64>,
    /// Seconds since 1970 by the switch's clock, whatever its zone is: the web page adds that. A clock that nobody set
    /// starts in the year 2000 or so.
    pub unix_time: Option<u64>,
    /// What it is about.
    pub category: Option<String>,
    /// How serious it is.
    pub severity: Option<String>,
    /// What happened.
    pub message: Option<String>,
}

impl LogEntry {
    /// Reads an entry of the `log-ram` or `log-flash` area.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        value.is_object().then(|| Self {
            index: value.number("idx"),
            unix_time: value.number("time"),
            category: value.text("category"),
            severity: value.text("severity"),
            message: value.text("msg"),
        })
    }

    /// Whether the switch's clock was set when this happened.
    #[must_use]
    pub fn has_time(&self) -> bool {
        self.unix_time.is_some_and(|time| time > CLOCK_IS_SET)
    }
}

/// The beginning of 2020. The switch is newer than that.
pub(crate) const CLOCK_IS_SET: u64 = 1_577_836_800;
pub(super) const YEAR_CLOCK_IS_SET: u32 = 2020;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lines_are_read() {
        let entry = |time: u64| {
            LogEntry::parse(
                &json!({"idx": 0, "time": time, "category": "CLI", "severity": "info",
                "msg": "Port 3 link up"}),
            )
            .unwrap()
        };
        assert!(entry(1_764_000_000).has_time());
        // 1 January 2000.
        assert!(!entry(946_688_727).has_time());
        assert_eq!(LogEntry::parse(&json!("x")), None);
    }
}
