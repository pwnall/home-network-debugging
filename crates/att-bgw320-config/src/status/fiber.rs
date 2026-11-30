//! The optical module.

use serde::Serialize;

use super::{number, on_off, text};
use crate::document::{Document, Section, Table};

/// The Fiber Status page.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Fiber {
    /// Whether the optical link is up.
    pub up: Option<bool>,
    /// The laser's wavelength, such as `1270 nm`.
    pub wavelength: Option<String>,
    /// The module's vendor.
    pub vendor: Option<String>,
    /// The module's part number.
    pub part: Option<String>,
    /// Whether the module reports that its transmitter failed.
    pub tx_fault: Option<bool>,
    /// Whether the module reports that it receives no light.
    pub rx_lost: Option<bool>,
    /// In degrees Celsius.
    pub temperature: Option<Reading>,
    /// Transmitted power, in dBm.
    pub tx_power: Option<Reading>,
    /// Received power, in dBm.
    pub rx_power: Option<Reading>,
    /// The laser's current, in the module's own unit. The page's help says amperes / 500,000.
    pub tx_bias: Option<Reading>,
    /// The supply voltage, cut off to whole volts, so it is of little use.
    pub vcc: Option<Reading>,
}

/// An optical reading.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Reading {
    /// The current value.
    pub value: f64,
    /// Thresholds of an alarm.
    pub alarm: Option<Thresholds>,
    /// Thresholds of a warning.
    pub warning: Option<Thresholds>,
}

/// The range that a reading should stay in.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Thresholds {
    /// The lowest good value.
    pub low: f64,
    /// The highest good value.
    pub high: f64,
    /// Whether the module reports that the value is, or was, out of the range.
    pub flagged: bool,
}

impl Reading {
    /// The distance to the closer warning threshold. Negative when the threshold is passed.
    #[must_use]
    pub fn margin(&self) -> Option<f64> {
        let range = self.warning.or(self.alarm)?;
        Some((self.value - range.low).min(range.high - self.value))
    }

    /// Whether the module reports an alarm or a warning.
    #[must_use]
    pub fn is_flagged(&self) -> bool {
        [self.alarm, self.warning]
            .iter()
            .flatten()
            .any(|range| range.flagged)
    }

    /// Reads the section whose heading starts with `name`. `scale` is how many units of the page make
    /// one unit of the reading.
    fn parse(doc: &Document, name: &str, scale: f64) -> Option<Self> {
        let section = doc
            .sections
            .iter()
            .find(|section| heading_value(&section.heading, name).is_some())?;
        let value: f64 = heading_value(&section.heading, name)?.parse().ok()?;
        Some(Self {
            value: value / scale,
            alarm: thresholds(section, "Alarm", scale),
            warning: thresholds(section, "Warning", scale),
        })
    }
}

/// The value in a heading such as `Rx Power Currently -240`.
fn heading_value<'a>(heading: &'a str, name: &str) -> Option<&'a str> {
    heading
        .strip_prefix(name)?
        .trim_start()
        .strip_prefix("Currently")
        .map(str::trim)
}

fn thresholds(section: &Section, label: &str, scale: f64) -> Option<Thresholds> {
    let row = section.tables.iter().find_map(|table: &Table| {
        table
            .rows
            .iter()
            .find(|row| row.first().is_some_and(|cell| cell == label))
    })?;
    let (low_flag, low) = threshold(row.get(1)?)?;
    let (high_flag, high) = threshold(row.get(2)?)?;
    Some(Thresholds {
        low: low / scale,
        high: high / scale,
        flagged: low_flag || high_flag,
    })
}

/// The flag and the threshold in `0 (Threshold -285)`.
fn threshold(cell: &str) -> Option<(bool, f64)> {
    let (flag, rest) = cell.split_once('(')?;
    let value = rest.trim_end_matches(')').strip_prefix("Threshold")?;
    Some((flag.trim() != "0", value.trim().parse().ok()?))
}

impl Fiber {
    /// Reads the Fiber Status page.
    #[must_use]
    pub fn parse(doc: &Document) -> Option<Self> {
        let main = doc.section("Fiber Status");
        let flag = |label| number::<u32>(main, label).map(|value| value != 0);
        let fiber = Self {
            up: text(main, "Optical WAN Operational Status")
                .as_deref()
                .and_then(on_off),
            wavelength: text(main, "Wave Length"),
            vendor: text(main, "Vendor Name"),
            part: text(main, "Vendor PN"),
            tx_fault: flag("Tx Fault State"),
            rx_lost: flag("Rx LOS State"),
            temperature: Reading::parse(doc, "Temperature", 1.0),
            tx_power: Reading::parse(doc, "Tx Power", 10.0),
            rx_power: Reading::parse(doc, "Rx Power", 10.0),
            tx_bias: Reading::parse(doc, "Tx Bias", 1.0),
            vcc: Reading::parse(doc, "Vcc", 1.0),
        };
        (fiber.rx_power.is_some() || fiber.up.is_some()).then_some(fiber)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readings_are_scaled_with_their_thresholds() {
        let doc = Document::parse(
            "<h1>Fiber Status</h1><table><tr><th>Optical WAN Operational Status</th><td>Up</td></tr>
             <tr><th>Rx LOS State</th><td>0</td></tr></table>
             <h1>Rx Power&nbsp;&nbsp;Currently -240</h1><table>
             <thead><tr><th>&nbsp;</th><th>Low</th><th>High</th></tr></thead>
             <tr><td>Alarm</td><td>0 (Threshold -300)</td><td>0 (Threshold -50)</td></tr>
             <tr><td>Warning</td><td>1 (Threshold -285)</td><td>0 (Threshold -70)</td></tr></table>",
        );
        let fiber = Fiber::parse(&doc).unwrap();
        assert_eq!(fiber.up, Some(true));
        assert_eq!(fiber.rx_lost, Some(false));
        let rx = fiber.rx_power.unwrap();
        assert!((rx.value + 24.0).abs() < 1e-9);
        assert_eq!(rx.alarm.unwrap().low, -30.0);
        assert!(rx.warning.unwrap().flagged);
        assert!(!rx.alarm.unwrap().flagged);
        assert!((rx.margin().unwrap() - 4.5).abs() < 1e-9);
        assert_eq!(fiber.tx_power, None);
    }

    #[test]
    fn margins_turn_negative_outside_the_range() {
        let range = Thresholds {
            low: 0.0,
            high: 10.0,
            flagged: false,
        };
        let reading = |value| Reading {
            value,
            alarm: None,
            warning: Some(range),
        };
        assert_eq!(reading(12.0).margin(), Some(-2.0));
        assert_eq!(reading(-1.0).margin(), Some(-1.0));
    }

    #[test]
    fn other_pages_have_no_readings() {
        assert_eq!(Fiber::parse(&Document::parse("<h1>Login</h1>")), None);
    }
}
