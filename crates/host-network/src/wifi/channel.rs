//! Frequencies, and the channels and bands that they belong to.

use std::fmt;

use serde::Serialize;

/// A range of frequencies that WiFi uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Band {
    /// 2.4 GHz.
    Ghz2,
    /// 5 GHz, with Japan's channels near 4.9 GHz.
    Ghz5,
    /// 6 GHz.
    Ghz6,
}

impl fmt::Display for Band {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ghz2 => "2.4 GHz",
            Self::Ghz5 => "5 GHz",
            Self::Ghz6 => "6 GHz",
        })
    }
}

/// The band of a frequency. `None` outside of the bands that this library knows.
#[must_use]
pub const fn band_of(frequency_mhz: u32) -> Option<Band> {
    match frequency_mhz {
        2401..=2495 => Some(Band::Ghz2),
        4900..=5924 => Some(Band::Ghz5),
        5925..=7125 => Some(Band::Ghz6),
        _ => None,
    }
}

/// The channel with this center frequency. `None` if there is none.
///
/// Channel numbers start over in each band: 2437 MHz and 5980 MHz are both channel 6. Centers of channels
/// that are wider than 20 MHz have numbers too.
#[must_use]
pub const fn channel_of(frequency_mhz: u32) -> Option<u32> {
    let base_mhz = match frequency_mhz {
        // These two are not where their neighbors would put them.
        2484 => return Some(14),
        5935 => return Some(2),
        2412..=2472 => 2407,
        4910..=4980 => 4000,
        5005..=5920 => 5000,
        5955..=7115 => 5950,
        _ => return None,
    };
    let offset_mhz = frequency_mhz - base_mhz;
    if offset_mhz.is_multiple_of(5) {
        Some(offset_mhz / 5)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_of_each_band() {
        for (mhz, channel, band) in [
            (2412, 1, Band::Ghz2),
            (2437, 6, Band::Ghz2),
            (2472, 13, Band::Ghz2),
            (2484, 14, Band::Ghz2),
            (4920, 184, Band::Ghz5),
            (4980, 196, Band::Ghz5),
            (5035, 7, Band::Ghz5),
            (5180, 36, Band::Ghz5),
            (5825, 165, Band::Ghz5),
            (5885, 177, Band::Ghz5),
            (5935, 2, Band::Ghz6),
            (5955, 1, Band::Ghz6),
            (5975, 5, Band::Ghz6),
            (5985, 7, Band::Ghz6),
            (7115, 233, Band::Ghz6),
        ] {
            assert_eq!(channel_of(mhz), Some(channel), "{mhz}");
            assert_eq!(band_of(mhz), Some(band), "{mhz}");
        }
    }

    #[test]
    fn other_frequencies_have_no_channel() {
        for mhz in [
            0,
            917,
            2407,
            2411,
            2414,
            2477,
            2483,
            2485,
            5000,
            5182,
            5925,
            5930,
            5940,
            5950,
            5953,
            7120,
            58320,
            u32::MAX,
        ] {
            assert_eq!(channel_of(mhz), None, "{mhz}");
        }
        for mhz in [0, 917, 2400, 2500, 4899, 7126, 58320, u32::MAX] {
            assert_eq!(band_of(mhz), None, "{mhz}");
        }
    }

    #[test]
    fn bands_have_names() {
        assert_eq!(Band::Ghz2.to_string(), "2.4 GHz");
        assert_eq!(serde_json::to_string(&Band::Ghz6).unwrap(), "\"ghz6\"");
    }
}
