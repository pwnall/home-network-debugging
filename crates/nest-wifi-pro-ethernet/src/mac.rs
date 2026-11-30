//! Ethernet addresses.

use std::fmt;

use serde::{Serialize, Serializer};

/// An Ethernet (MAC) address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Where bridges send their BPDUs.
    pub const BRIDGE_GROUP: Self = Self([0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]);

    /// Whether this is the address of several devices: a multicast address, or the broadcast address.
    #[must_use]
    pub const fn is_group(self) -> bool {
        self.0[0] & 1 != 0
    }

    /// Whether the address was made up on site, so that its first half does not name a vendor.
    #[must_use]
    pub const fn is_local(self) -> bool {
        self.0[0] & 2 != 0
    }

    /// The organization that the address belongs to, by the IEEE's list.
    #[must_use]
    pub fn vendor(self) -> Option<&'static str> {
        if self.is_group() || self.is_local() {
            return None;
        }
        oui_data::lookup(&self.to_string()).map(|entry| entry.organization())
    }

    /// Whether the address is one of Google's. Phones and speakers have them too, not only WiFi units.
    #[must_use]
    pub fn is_google(self) -> bool {
        self.vendor()
            .is_some_and(|vendor| vendor.contains("Google") || vendor.starts_with("Nest Labs"))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendors_are_looked_up_for_addresses_that_have_one() {
        // A Nest WiFi Pro, other Google products, and Nest Labs.
        for prefix in [
            [0xb8, 0x7b, 0xd4],
            [0x38, 0x86, 0xf7],
            [0xdc, 0xe5, 0x5b],
            [0xf0, 0xef, 0x86],
            [0x18, 0xb4, 0x30],
        ] {
            let [a, b, c] = prefix;
            assert!(Mac([a, b, c, 0, 0, 1]).is_google(), "{prefix:x?}");
        }
        let trendnet = Mac([0x78, 0x2d, 0x7e, 0, 0, 1]);
        assert!(trendnet.vendor().is_some_and(|name| name.contains("TREND")));
        assert!(!trendnet.is_google());
        // The same prefix as the first one, but made up on site.
        assert_eq!(Mac([0xba, 0x7b, 0xd4, 0, 0, 1]).vendor(), None);
        assert_eq!(Mac([0xff; 6]).vendor(), None);
    }

    #[test]
    fn addresses_are_shown_the_usual_way() {
        let mac = Mac([0x02, 0, 0, 0, 0xab, 1]);
        assert_eq!(mac.to_string(), "02:00:00:00:ab:01");
        assert_eq!(format!("{mac:?}"), "02:00:00:00:ab:01");
        assert_eq!(
            serde_json::to_string(&mac).unwrap(),
            "\"02:00:00:00:ab:01\""
        );
        assert!(mac.is_local() && !mac.is_group());
        assert!(Mac::BRIDGE_GROUP.is_group() && !Mac::BRIDGE_GROUP.is_local());
    }
}
