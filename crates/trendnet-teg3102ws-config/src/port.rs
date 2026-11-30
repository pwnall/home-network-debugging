//! Port names.
//!
//! The switch names a port in two ways. Most of the API uses texts: `"1"` to `"10"`, and `"t1"` to `"t8"` for
//! trunks. Some of it uses numbers, where the trunks are 53 to 60. A few places use a number where a text is
//! expected, so both are understood everywhere.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

/// The highest number that the API gives to a physical port. This model has 10 ports.
const LAST_PHYSICAL: u64 = 52;
const TRUNKS: u64 = 8;

/// A port of the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortId {
    /// A socket on the front, such as 1.
    Physical(u8),
    /// Ports that are used as one, such as t1.
    Trunk(u8),
}

impl PortId {
    /// The port with a number, as in the port counters.
    #[must_use]
    pub fn from_number(number: u64) -> Option<Self> {
        if (1..=LAST_PHYSICAL).contains(&number) {
            return u8::try_from(number).ok().map(Self::Physical);
        }
        let trunk = number.checked_sub(LAST_PHYSICAL)?;
        if (1..=TRUNKS).contains(&trunk) {
            return u8::try_from(trunk).ok().map(Self::Trunk);
        }
        None
    }

    /// The port's number, as in the port counters.
    #[must_use]
    pub fn number(self) -> u64 {
        match self {
            Self::Physical(number) => number.into(),
            Self::Trunk(number) => LAST_PHYSICAL + u64::from(number),
        }
    }

    /// The physical port's number. `None` for trunks.
    #[must_use]
    pub fn physical(self) -> Option<u8> {
        match self {
            Self::Physical(number) => Some(number),
            Self::Trunk(_) => None,
        }
    }

    /// A port as the switch names it, be it a text or a number.
    #[must_use]
    pub fn from_json(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) => text.parse().ok(),
            other => other.as_u64().and_then(Self::from_number),
        }
    }
}

impl fmt::Display for PortId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Physical(number) => write!(f, "{number}"),
            Self::Trunk(number) => write!(f, "t{number}"),
        }
    }
}

/// A text that does not name a port.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a port. Ports are named like 3 or t1, and ranges like 1-4")]
pub struct NotAPort(String);

impl FromStr for PortId {
    type Err = NotAPort;

    fn from_str(text: &str) -> Result<Self, NotAPort> {
        let number = |digits: &str| -> Option<u64> {
            let plain = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
            plain.then(|| digits.parse().ok()).flatten()
        };
        let number = match text.strip_prefix(['t', 'T']) {
            Some(digits) => number(digits)
                .filter(|trunk| (1..=TRUNKS).contains(trunk))
                .map(|trunk| trunk + LAST_PHYSICAL),
            None => number(text).filter(|port| *port <= LAST_PHYSICAL),
        };
        number
            .and_then(Self::from_number)
            .ok_or_else(|| NotAPort(text.to_owned()))
    }
}

impl Serialize for PortId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PortId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Parses a list such as `1-4,9,t1`.
///
/// # Errors
///
/// When a part of it is not a port, or not a range of ports of one kind.
pub fn parse_ports(text: &str) -> Result<BTreeSet<PortId>, NotAPort> {
    let mut ports = BTreeSet::new();
    for part in text.split(',') {
        let part = part.trim();
        let Some((first, last)) = part.split_once('-') else {
            ports.insert(part.parse()?);
            continue;
        };
        let (first, last): (PortId, PortId) = (first.trim().parse()?, last.trim().parse()?);
        let same_kind = first.physical().is_some() == last.physical().is_some();
        if !same_kind || first > last {
            return Err(NotAPort(part.to_owned()));
        }
        ports.extend((first.number()..=last.number()).filter_map(PortId::from_number));
    }
    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use PortId::{Physical, Trunk};

    #[test]
    fn names_and_numbers_are_the_same_ports() {
        for (text, number, port) in [
            ("1", 1, Physical(1)),
            ("10", 10, Physical(10)),
            ("t1", 53, Trunk(1)),
            ("t8", 60, Trunk(8)),
        ] {
            assert_eq!(text.parse(), Ok(port));
            assert_eq!(port.to_string(), text);
            assert_eq!(PortId::from_number(number), Some(port));
            assert_eq!(port.number(), number);
            assert_eq!(PortId::from_json(&json!(text)), Some(port));
            assert_eq!(PortId::from_json(&json!(number)), Some(port));
        }
        for text in [
            "",
            "0",
            "t0",
            "t9",
            "53",
            "-1",
            "+1",
            "1.0",
            "t",
            "port",
            "tt1",
            "999999999999999999999",
        ] {
            assert!(text.parse::<PortId>().is_err(), "{text}");
        }
        for number in [0, 61, u64::MAX] {
            assert_eq!(PortId::from_number(number), None);
        }
        for value in [json!(null), json!(1.5), json!(-1), json!([1])] {
            assert_eq!(PortId::from_json(&value), None);
        }
    }

    #[test]
    fn lists_are_parsed() {
        let list = |text| parse_ports(text).map(|ports| ports.into_iter().collect::<Vec<_>>());
        assert_eq!(
            list("9, 1-3,t1-t2").unwrap(),
            [
                Physical(1),
                Physical(2),
                Physical(3),
                Physical(9),
                Trunk(1),
                Trunk(2)
            ]
        );
        for text in ["", "1,", "3-1", "1-t2", "t1-3", "1-", "all", "1--2"] {
            assert!(list(text).is_err(), "{text}");
        }
    }

    #[test]
    fn ports_survive_a_file() {
        let text = serde_json::to_string(&[Physical(3), Trunk(1)]).unwrap();
        assert_eq!(text, r#"["3","t1"]"#);
        let ports: Vec<PortId> = serde_json::from_str(&text).unwrap();
        assert_eq!(ports, [Physical(3), Trunk(1)]);
    }
}
