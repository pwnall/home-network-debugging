//! Fiber modules.

use serde::Serialize;
use serde_json::Value;

use crate::json::Lenient;

/// The readings of a fiber module.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Sfp {
    /// Whether there is a module. `None` if the switch does not tell.
    pub present: Option<bool>,
    /// The maker.
    pub vendor: Option<String>,
    /// The maker's name of the module.
    pub part: Option<String>,
    /// The connector.
    pub connector: Option<String>,
    /// The speed that the module is made for.
    pub bit_rate: Option<String>,
    /// The wavelength of the laser.
    pub wavelength: Option<String>,
    /// Whether the module measures itself. Cables with fixed modules often do not.
    pub measures: Option<bool>,
    /// Degrees Celsius.
    pub celsius: Option<f64>,
    /// Volts of the supply.
    pub volts: Option<f64>,
    /// Milliamperes of the laser.
    pub laser_ma: Option<f64>,
    /// Sent light, in dBm.
    pub tx_dbm: Option<f64>,
    /// Received light, in dBm. `None` if there is none at all.
    pub rx_dbm: Option<f64>,
    /// Whether the laser failed.
    pub tx_fault: Option<bool>,
    /// Whether no light is received.
    pub rx_lost: Option<bool>,
    /// Readings beyond the module's alarm limits. Empty if there are none, and `None` if the switch does not tell.
    pub alarms: Option<String>,
    /// Readings beyond the module's warning limits, in the same way.
    pub warnings: Option<String>,
}

impl Sfp {
    /// Reads what the switch tells about a module. `None` if it says that there is no module.
    #[must_use]
    pub fn parse(value: &Value) -> Option<Self> {
        let none = Value::Null;
        let module = value.get("SFP").unwrap_or(&none);
        let readings = value.get("DDM").unwrap_or(&none);
        let present = module.flag("Present");
        if present == Some(false) {
            return None;
        }
        // Like "39.48 C".
        let reading = |name: &str| {
            let text = readings.text(name)?;
            let number = text.split_whitespace().next()?.parse::<f64>().ok()?;
            number.is_finite().then_some(number)
        };
        let flags = |name: &str| {
            let text = readings.get(name)?.as_str()?.trim();
            let nothing = ["", "none", "n/a", "no"];
            let none = nothing.contains(&text.to_ascii_lowercase().as_str());
            Some(if none { String::new() } else { text.to_owned() })
        };
        let text = |name: &str| module.text(name).map(|text| text.trim().to_owned());
        Some(Self {
            present,
            // Yes, misspelled.
            vendor: text("VenderName"),
            part: text("PartNum"),
            connector: text("ConnectorType"),
            bit_rate: text("NominalBitRate"),
            wavelength: text("LaserWaveLen"),
            measures: module.flag("DDMSupport"),
            celsius: reading("Temperature"),
            volts: reading("Voltage"),
            laser_ma: reading("TxLaserBias"),
            tx_dbm: reading("TxPower"),
            rx_dbm: reading("RxPower"),
            tx_fault: readings.flag("TxFaultState"),
            rx_lost: readings.flag("RxLOSState"),
            alarms: flags("AlarmFlag"),
            warnings: flags("WarnFlag"),
        })
    }

    /// Whether the module has nothing to complain about. `None` if the switch does not tell all of it.
    #[must_use]
    pub fn is_fine(&self) -> Option<bool> {
        let quiet = |text: &Option<String>| text.as_ref().map(String::is_empty);
        let parts = [
            self.tx_fault.map(|fault| !fault),
            self.rx_lost.map(|lost| !lost),
            quiet(&self.alarms),
            quiet(&self.warnings),
        ];
        if parts.contains(&Some(false)) {
            return Some(false);
        }
        parts.iter().all(Option::is_some).then_some(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn modules_are_read() {
        let sfp = Sfp::parse(&json!({
            "SFP": {"Present": true, "VenderName": "ACME  ", "PartNum": "X", "SerialNum": "made-up",
                "NominalBitRate": "10.3 Gbps", "DDMSupport": true},
            "DDM": {"Temperature": "39.48 C", "Voltage": "3.32 V", "TxLaserBias": "4.92 mA",
                "TxPower": "-6.65 dBm", "RxPower": "-inf dBm", "TxFaultState": false, "RxLOSState": true,
                "AlarmFlag": "RxPWR Low.", "WarnFlag": "N/A"},
        }))
        .unwrap();
        assert_eq!(sfp.vendor.as_deref(), Some("ACME"));
        assert_eq!((sfp.celsius, sfp.tx_dbm), (Some(39.48), Some(-6.65)));
        assert_eq!((sfp.rx_dbm, sfp.rx_lost), (None, Some(true)));
        assert_eq!(sfp.alarms.as_deref(), Some("RxPWR Low."));
        assert_eq!(sfp.warnings.as_deref(), Some(""));
        assert_eq!(sfp.is_fine(), Some(false));
        assert!(!serde_json::to_string(&sfp).unwrap().contains("made-up"));
    }

    #[test]
    fn empty_ports_have_no_module() {
        assert_eq!(
            Sfp::parse(&json!({"SFP": {"Present": false}, "DDM": {}})),
            None
        );
        // A cable without measurements.
        let cable = Sfp::parse(&json!({"SFP": {"Present": true, "DDMSupport": false}})).unwrap();
        assert_eq!((cable.measures, cable.rx_lost), (Some(false), None));
        assert_eq!(cable.is_fine(), None);
    }

    #[test]
    fn nothing_is_not_the_same_as_no_module() {
        for value in [
            json!(null),
            json!({}),
            json!({"SFP": {}}),
            json!({"Sfp": 1}),
        ] {
            let unknown = Sfp::parse(&value);
            assert_eq!(unknown, Some(Sfp::default()), "{value}");
            assert_eq!(unknown.unwrap().is_fine(), None);
        }
        let fine = Sfp::parse(
            &json!({"SFP": {"Present": true}, "DDM": {"TxFaultState": false,
            "RxLOSState": false, "AlarmFlag": "", "WarnFlag": "None"}}),
        );
        assert_eq!(fine.unwrap().is_fine(), Some(true));
    }
}
