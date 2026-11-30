//! Ethernet addresses.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An Ethernet address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac([u8; 6]);

impl Mac {
    /// The address with these bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// The company that the address was registered for. `None` for addresses that a device made up, such as
    /// the private addresses of phones.
    #[must_use]
    pub fn vendor(&self) -> Option<&'static str> {
        // Only whole addresses get here. The lookup would panic on text that is not plain ASCII.
        oui_data::lookup(&self.to_string()).map(oui_data::OuiData::organization)
    }

    /// Whether Google made the device. The Nest units are such devices, and others at home are as well.
    #[must_use]
    pub fn is_google(&self) -> bool {
        self.vendor()
            .is_some_and(|vendor| vendor.starts_with("Google"))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// A text that is not an Ethernet address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not an Ethernet address")]
pub struct NotAMac;

impl FromStr for Mac {
    type Err = NotAMac;

    fn from_str(text: &str) -> Result<Self, NotAMac> {
        let mut bytes = [0; 6];
        let mut parts = text.trim().split([':', '-']);
        for byte in &mut bytes {
            let part = parts.next().ok_or(NotAMac)?;
            if part.len() != 2 || !part.bytes().all(|digit| digit.is_ascii_hexdigit()) {
                return Err(NotAMac);
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| NotAMac)?;
        }
        match parts.next() {
            None => Ok(Self(bytes)),
            Some(_) => Err(NotAMac),
        }
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_parsed_and_shown() {
        let mac = Mac::new([2, 0, 0, 0xab, 0, 1]);
        for text in [
            "02:00:00:ab:00:01",
            "02-00-00-AB-00-01",
            " 02:00:00:AB:00:01 ",
        ] {
            assert_eq!(text.parse(), Ok(mac), "{text}");
        }
        assert_eq!(mac.to_string(), "02:00:00:ab:00:01");
        for text in [
            "",
            "02:00:00:ab:00",
            "02:00:00:ab:00:01:02",
            "02:00:00:ab:00:0g",
            "02:00:00:ab:00:+1",
            "2:0:0:ab:0:1",
            "\u{e9}\u{e9}:\u{e9}:00:00:00:00",
        ] {
            assert_eq!(text.parse::<Mac>(), Err(NotAMac), "{text}");
        }
    }

    #[test]
    fn vendors_are_known() {
        // The first three bytes are the vendor's. The rest is made up.
        let nest: Mac = "b8:7b:d4:00:00:01".parse().unwrap();
        assert!(nest.is_google(), "{:?}", nest.vendor());
        let switch: Mac = "78:2d:7e:00:00:01".parse().unwrap();
        assert!(!switch.is_google());
        assert!(switch.vendor().unwrap().to_lowercase().contains("trendnet"));
        assert_eq!(Mac::new([2, 0, 0, 0, 0, 1]).vendor(), None);
    }

    #[test]
    fn addresses_survive_a_file() {
        let mac = Mac::new([2, 0, 0, 0, 0, 1]);
        let text = serde_json::to_string(&mac).unwrap();
        assert_eq!(text, r#""02:00:00:00:00:01""#);
        assert_eq!(serde_json::from_str::<Mac>(&text).unwrap(), mac);
        assert!(serde_json::from_str::<Mac>(r#""x""#).is_err());
    }
}
