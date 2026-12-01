//! The switch as a whole.

use serde::Serialize;
use serde_json::Value;

use crate::clock::parse_time;
use crate::json::Lenient;
use crate::mac::Mac;
use crate::port::PortId;

use super::log::YEAR_CLOCK_IS_SET;

/// The model, firmware and uptime.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SystemInfo {
    /// The model.
    pub model: Option<String>,
    /// The name that somebody gave it.
    pub name: Option<String>,
    /// The firmware version.
    pub firmware: Option<String>,
    /// The hardware version.
    pub hardware: Option<String>,
    /// The switch's Ethernet address.
    pub mac: Option<Mac>,
    /// Seconds since the last restart.
    pub uptime_s: Option<u64>,
    /// The switch's clock, as it shows it.
    pub clock: Option<String>,
    /// When the switch started by that clock, as it stands now, in seconds since 1970.
    pub own_start: Option<u64>,
    /// The number of ports.
    pub ports: Option<u64>,
    /// How many of the ports are for fiber. They are the last ones.
    pub fiber: Option<u64>,
    /// Degrees Celsius. Only means something if the board has a sensor.
    pub celsius: Option<f64>,
    /// The state of the fan. This model has none.
    pub fan: Option<String>,
    /// Whether the password is still the one of a new switch.
    pub first_login: Option<bool>,
}

impl SystemInfo {
    /// Reads the `status` area.
    #[must_use]
    pub fn parse(value: &Value) -> Self {
        let uptime = value.number("upTime");
        let clock = value.text("systemDateTime");
        let shown = clock.as_deref().and_then(parse_clock);
        Self {
            model: value.text("modelName"),
            name: value.text("deviceName"),
            firmware: value.text("firmwareVersion"),
            hardware: value.text("hardwareVersion"),
            mac: value.mac("macAddr"),
            uptime_s: uptime,
            own_start: shown
                .zip(uptime)
                .and_then(|(shown, uptime)| shown.checked_sub(uptime)),
            clock,
            ports: value.number("totalPorts"),
            fiber: value.number("fiberPortCount"),
            celsius: value.real("temperature"),
            fan: value.text("fanStatus"),
            first_login: value.flag("isFirstLogin"),
        }
    }

    /// Whether somebody set the clock. `None` if it shows no year.
    #[must_use]
    pub fn clock_is_set(&self) -> Option<bool> {
        let numbers = self.clock.as_deref()?.split(|c: char| !c.is_ascii_digit());
        let year = numbers
            .filter(|digits| digits.len() == 4)
            .find_map(|year| year.parse::<u32>().ok())?;
        Some(year >= YEAR_CLOCK_IS_SET)
    }

    /// The ports for fiber.
    #[must_use]
    pub fn fiber_ports(&self) -> Vec<PortId> {
        let (Some(ports), Some(fiber)) = (self.ports, self.fiber) else {
            return Vec::new();
        };
        // Not more than there can be, whatever the switch says.
        let ports = ports.min(52);
        let first = ports.saturating_sub(fiber) + 1;
        (first..=ports).filter_map(PortId::from_number).collect()
    }

    /// Whether a port is for fiber. `None` if that cannot be told.
    #[must_use]
    pub fn is_fiber(&self, port: PortId) -> Option<bool> {
        let (ports, fiber) = (self.ports?, self.fiber?);
        let number = u64::from(port.physical()?);
        Some(number <= ports && number > ports.saturating_sub(fiber))
    }
}

/// Reads a time like `Mon Nov 30 2026 12:00:00 (UTC +00:00 )`. Returns seconds since 1970.
fn parse_clock(text: &str) -> Option<u64> {
    let words: Vec<_> = text.split_whitespace().collect();
    let [_, month, day, year, time, _, zone, ..] = words[..] else {
        return None;
    };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = MONTHS.iter().position(|known| *known == month)? + 1;
    let zone = zone.trim_end_matches(')');
    parse_time(&format!("{year}-{month:02}-{day:0>2}T{time}{zone}"))
}

/// The CPU and memory load.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Load {
    /// Percent of the time in which the CPU had nothing to do.
    pub cpu_idle_percent: Option<f64>,
    /// Percent of the time in which the CPU ran programs.
    pub cpu_user_percent: Option<f64>,
    /// Percent of the time in which the CPU ran the system.
    pub cpu_system_percent: Option<f64>,
    /// Percent of the time in which the CPU handled packets and other interrupts.
    pub cpu_interrupt_percent: Option<f64>,
    /// Memory in kB.
    pub memory_kb: Option<u64>,
    /// Used memory in kB.
    pub memory_used_kb: Option<u64>,
}

impl Load {
    /// Reads the `load` area.
    #[must_use]
    pub fn parse(value: &Value) -> Self {
        let none = Value::Null;
        let cpu = value.get("cpuUtil").unwrap_or(&none);
        let memory = value.get("memUtil").unwrap_or(&none);
        let interrupt = match (cpu.real("irq"), cpu.real("soft")) {
            (None, None) => None,
            (irq, soft) => Some(irq.unwrap_or_default() + soft.unwrap_or_default()),
        };
        Self {
            cpu_idle_percent: cpu.real("idle"),
            cpu_user_percent: cpu.real("usr"),
            cpu_system_percent: cpu.real("sys"),
            cpu_interrupt_percent: interrupt,
            memory_kb: memory.number("total"),
            memory_used_kb: memory.number("used"),
        }
    }
}

/// What hardware the switch has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Board {
    /// The kind of temperature sensor.
    pub sensor: Option<String>,
    /// The largest number of addresses that the switch can remember.
    pub addresses: Option<u64>,
    /// The number of ports on the front.
    pub ports: Option<u64>,
}

impl Board {
    /// Reads the `board` area.
    #[must_use]
    pub fn parse(value: &Value) -> Self {
        Self {
            sensor: value.text("sensorType"),
            addresses: value.number("maxL2TableSize"),
            ports: value.number("maxFrontPortNo"),
        }
    }

    /// Whether there is a temperature sensor. `None` if the switch does not tell.
    #[must_use]
    pub fn has_sensor(&self) -> Option<bool> {
        let sensor = self.sensor.as_ref()?;
        Some(!sensor.eq_ignore_ascii_case("none"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_system_is_read() {
        let info = SystemInfo::parse(&json!({
            "deviceName": "name", "systemDateTime": "Sat Jan 1 2000", "upTime": 5505,
            "macAddr": "02:00:00:00:00:01", "serialNo": "made-up", "modelName": "TEG-3102WS",
            "totalPorts": 10, "fiberPortCount": 2, "firmwareVersion": "v1.00.16", "temperature": 0,
            "isFirstLogin": false, "checkCode": "made-up",
        }));
        assert_eq!(info.uptime_s, Some(5505));
        let fiber = [PortId::Physical(9), PortId::Physical(10)];
        assert_eq!(info.fiber_ports(), fiber);
        assert_eq!(info.is_fiber(PortId::Physical(8)), Some(false));
        assert_eq!(info.is_fiber(PortId::Physical(9)), Some(true));
        assert_eq!(info.is_fiber(PortId::Trunk(1)), None);
        let text = serde_json::to_string(&info).unwrap();
        assert!(!text.contains("made-up"), "{text}");
        assert_eq!(SystemInfo::parse(&json!(null)), SystemInfo::default());
    }

    #[test]
    fn the_start_is_told_by_the_own_clock() {
        let started = |clock: &str, uptime: u64| {
            SystemInfo::parse(&json!({"systemDateTime": clock, "upTime": uptime})).own_start
        };
        let noon = 1_796_040_000;
        for clock in [
            "Mon Nov 30 2026 12:00:00 (UTC +00:00 )",
            "Mon Nov 30 2026 13:00:00 (UTC +01:00 )",
            "Mon Nov 30 2026 08:30:00 (UTC -03:30)",
        ] {
            assert_eq!(started(clock, 100), Some(noon - 100), "{clock}");
        }
        let year_2000 = 946_684_800;
        assert_eq!(
            started("Sat Jan 1 2000 00:01:40 (UTC +00:00 )", 40),
            Some(year_2000 + 60)
        );
        assert_eq!(
            started("Sat Jan 01 2000 00:01:40 (UTC +00:00 )", 40),
            Some(year_2000 + 60)
        );
        for odd in [
            "",
            "Sat Jan 1 2000",
            "Mon Nov 31 2026 12:00:00 (UTC +00:00 )",
            "a b c d e f g",
        ] {
            assert_eq!(started(odd, 0), None, "{odd}");
        }
        assert_eq!(
            started("Sat Jan 1 2000 00:00:00 (UTC +00:00 )", u64::MAX),
            None
        );
    }

    #[test]
    fn odd_numbers_of_ports_are_survived() {
        for (ports, fiber, count) in [(10, 20, 10), (0, 0, 0), (u64::MAX, 1, 1), (3, 0, 0)] {
            let info = SystemInfo {
                ports: Some(ports),
                fiber: Some(fiber),
                ..SystemInfo::default()
            };
            assert_eq!(info.fiber_ports().len(), count, "{ports} {fiber}");
            assert!(info.is_fiber(PortId::Physical(1)).is_some());
        }
    }

    #[test]
    fn the_load_is_read() {
        let load = Load::parse(&json!({
            "cpuUtil": {"usr": 2.79, "sys": 1.49, "irq": 0, "soft": 0.5, "idle": "95.72"},
            "memUtil": {"total": 491_036, "used": 231_864},
        }));
        assert_eq!(load.cpu_idle_percent, Some(95.72));
        assert_eq!(load.cpu_interrupt_percent, Some(0.5));
        assert_eq!(load.memory_used_kb, Some(231_864));
        assert_eq!(Load::parse(&json!({})), Load::default());
    }

    #[test]
    fn the_board_is_read() {
        let board = |sensor: Value| Board::parse(&json!({"sensorType": sensor})).has_sensor();
        assert_eq!(board(json!("LM63_I2C")), Some(true));
        assert_eq!(board(json!("NONE")), Some(false));
        assert_eq!(board(json!(null)), None);
    }
}
