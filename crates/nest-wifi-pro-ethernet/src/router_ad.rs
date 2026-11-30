//! IPv6 router advertisements: which devices offer to forward traffic.

use std::fmt;
use std::net::Ipv6Addr;

use serde::{Serialize, Serializer};

use crate::bytes::Reader;
use crate::frame::Malformed;
use crate::mac::Mac;

/// The type of an ICMPv6 message that is a router advertisement.
pub const ICMP_TYPE: u8 = 134;

const OPTION_SOURCE: u8 = 1;
const OPTION_PREFIX: u8 = 3;
const OPTION_MTU: u8 = 5;
const OPTION_ROUTE: u8 = 24;
const OPTION_DNS: u8 = 25;

/// How much a router wants to be preferred to others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum Preference {
    High,
    Medium,
    Low,
}

impl Preference {
    const fn from_flags(flags: u8) -> Self {
        match flags & 0x18 {
            0x08 => Self::High,
            0x18 => Self::Low,
            // One value is reserved, and is to be treated like this.
            _ => Self::Medium,
        }
    }
}

impl fmt::Display for Preference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        })
    }
}

/// A range of addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prefix {
    /// The first address.
    pub address: Ipv6Addr,
    /// How many bits of it all addresses have.
    pub length: u8,
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.length)
    }
}

impl Serialize for Prefix {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Addresses that devices can use, or that are on the link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct PrefixInfo {
    /// The addresses.
    pub prefix: Prefix,
    /// Whether the addresses are reached directly.
    pub on_link: bool,
    /// Whether devices choose an address among them.
    pub autonomous: bool,
    /// How long this is valid.
    pub valid_seconds: u32,
    /// How long new connections should use the addresses.
    pub preferred_seconds: u32,
}

/// Addresses that the router leads to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Route {
    /// The addresses.
    pub prefix: Prefix,
    /// How much this route should be preferred to others.
    pub preference: Preference,
    /// How long this is valid.
    pub lifetime_seconds: u32,
}

/// A router advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct RouterAd {
    /// Whether addresses come from DHCPv6.
    pub managed: bool,
    /// Whether other settings come from DHCPv6.
    pub other_config: bool,
    /// The flag of stub routers (RFC 10075, not checked in the IANA's registry). These only lead to a network
    /// of their own, such as Thread.
    pub stub_router: bool,
    /// How much the router wants to be preferred as the default router.
    pub preference: Preference,
    /// How long the router wants to be a default router. 0 if it does not.
    pub lifetime_seconds: u16,
    /// The router's Ethernet address.
    pub source_mac: Option<Mac>,
    /// The largest packet.
    pub mtu: Option<u32>,
    /// Addresses on the link.
    pub prefixes: Vec<PrefixInfo>,
    /// Addresses that the router leads to.
    pub routes: Vec<Route>,
    /// DNS servers.
    pub dns: Vec<Ipv6Addr>,
}

impl RouterAd {
    /// Parses an ICMPv6 message.
    ///
    /// # Errors
    ///
    /// When this is not a router advertisement, or is cut off.
    pub fn parse(message: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new(message);
        let mut ad = Self::read(&mut reader)
            .ok_or(Malformed::new("router advertisement", "it is too short"))?;
        if message.first() != Some(&ICMP_TYPE) || message.get(1) != Some(&0) {
            return Err(Malformed::new(
                "router advertisement",
                "it has another type or code",
            ));
        }
        let wrong = Malformed::new("router advertisement", "an option is wrong");
        while !reader.is_empty() {
            ad.read_option(&mut reader).ok_or(wrong)?;
        }
        Ok(ad)
    }

    fn read(reader: &mut Reader<'_>) -> Option<Self> {
        let _type_code_checksum: [u8; 4] = reader.array()?;
        let _hop_limit = reader.u8()?;
        let flags = reader.u8()?;
        let lifetime_seconds = reader.u16()?;
        let _reachable_ms = reader.u32()?;
        let _retransmit_ms = reader.u32()?;
        Some(Self {
            managed: flags & 0x80 != 0,
            other_config: flags & 0x40 != 0,
            stub_router: flags & 0x02 != 0,
            preference: Preference::from_flags(flags),
            lifetime_seconds,
            source_mac: None,
            mtu: None,
            prefixes: Vec::new(),
            routes: Vec::new(),
            dns: Vec::new(),
        })
    }

    /// Reads an option. `None` if it is wrong.
    fn read_option(&mut self, reader: &mut Reader<'_>) -> Option<()> {
        let kind = reader.u8()?;
        let units = reader.u8()?;
        // The length includes the two bytes that were just read.
        let length = (usize::from(units) * 8).checked_sub(2)?;
        let mut option = Reader::new(reader.bytes(length)?);
        match kind {
            OPTION_SOURCE => self.source_mac = Some(Mac(option.array()?)),
            OPTION_PREFIX => {
                let length = option.u8()?;
                let flags = option.u8()?;
                let valid_seconds = option.u32()?;
                let preferred_seconds = option.u32()?;
                let _reserved = option.u32()?;
                let address = Ipv6Addr::from(option.array::<16>()?);
                self.prefixes.push(PrefixInfo {
                    prefix: Prefix { address, length },
                    on_link: flags & 0x80 != 0,
                    autonomous: flags & 0x40 != 0,
                    valid_seconds,
                    preferred_seconds,
                });
            }
            OPTION_MTU => {
                let _reserved = option.u16()?;
                self.mtu = Some(option.u32()?);
            }
            OPTION_ROUTE => {
                let length = option.u8()?;
                let preference = Preference::from_flags(option.u8()?);
                let lifetime_seconds = option.u32()?;
                let mut address = [0; 16];
                // Zeros at the end can be left out.
                let given = option.rest();
                address.get_mut(..given.len())?.copy_from_slice(given);
                let address = Ipv6Addr::from(address);
                self.routes.push(Route {
                    prefix: Prefix { address, length },
                    preference,
                    lifetime_seconds,
                });
            }
            OPTION_DNS => {
                let _reserved = option.u16()?;
                let _lifetime_seconds = option.u32()?;
                while let Some(address) = option.array::<16>() {
                    self.dns.push(address.into());
                }
            }
            _ => {}
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a Nest WiFi router sent, with a made-up prefix.
    const NEST: [u8; 32] = [
        134, 0, 0, 0, 64, 0x42, 0x0e, 0x10, // type, checksum, hop limit, flags, lifetime
        0, 0, 0, 0, 0, 0, 0, 1, // times
        24, 2, 64, 0x18, 0, 0, 0x07, 0x08, // route
        0xfd, 0, 0, 0, 0, 1, 0, 1, // prefix
    ];

    fn with_option(option: &[u8]) -> Result<RouterAd, Malformed> {
        let mut message = NEST[..16].to_vec();
        message.extend(option);
        RouterAd::parse(&message)
    }

    #[test]
    fn the_advertisement_of_a_nest_router_is_read_in_full() {
        assert_eq!(
            RouterAd::parse(&NEST).unwrap(),
            RouterAd {
                managed: false,
                other_config: true,
                stub_router: true,
                preference: Preference::Medium,
                lifetime_seconds: 3600,
                source_mac: None,
                mtu: None,
                prefixes: Vec::new(),
                routes: vec![Route {
                    prefix: Prefix {
                        address: "fd00:0:1:1::".parse().unwrap(),
                        length: 64,
                    },
                    preference: Preference::Low,
                    lifetime_seconds: 1800,
                }],
                dns: Vec::new(),
            }
        );
    }

    #[test]
    fn options_are_read() {
        let mut option = vec![3, 4, 64, 0xc0, 0, 0, 0, 10, 0, 0, 0, 5, 0, 0, 0, 0];
        option.extend([0x20, 1, 0x0d, 0xb8]);
        option.extend([0; 12]);
        option.extend([1, 1, 2, 0, 0, 0, 0, 1]);
        option.extend([5, 1, 0, 0, 0, 0, 5, 0xdc]);
        option.extend([25, 3, 0, 0, 0, 0, 0, 9, 0x20, 1, 0x0d, 0xb8]);
        option.extend([0; 11]);
        option.push(1);
        // Options that are not known.
        option.extend([200, 1, 0, 0, 0, 0, 0, 0]);
        // A route for everything.
        option.extend([24, 1, 0, 0x08, 0, 0, 0, 1]);
        let ad = with_option(&option).unwrap();
        assert_eq!(ad.prefixes[0].prefix.to_string(), "2001:db8::/64");
        assert!(ad.prefixes[0].on_link && ad.prefixes[0].autonomous);
        assert_eq!(ad.prefixes[0].valid_seconds, 10);
        assert_eq!(ad.prefixes[0].preferred_seconds, 5);
        assert_eq!(ad.source_mac, Some(Mac([2, 0, 0, 0, 0, 1])));
        assert_eq!(ad.mtu, Some(1500));
        assert_eq!(ad.dns, ["2001:db8::1".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(ad.routes[0].prefix.to_string(), "::/0");
        assert_eq!(ad.routes[0].preference, Preference::High);
    }

    #[test]
    fn wrong_options_are_refused() {
        for option in [
            // Without a length, cut off, and too long for an address.
            &[24, 0, 0, 0, 0, 0, 0, 0][..],
            &[24, 2, 64, 0, 0, 0, 0, 0],
            &[24],
            &[
                24, 4, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0,
            ],
            &[3, 1, 64, 0, 0, 0, 0, 0],
        ] {
            let error = with_option(option).unwrap_err();
            assert_eq!(error.why, "an option is wrong", "{option:?}");
        }
    }

    #[test]
    fn other_messages_are_refused() {
        for length in 0..NEST.len() {
            let parsed = RouterAd::parse(&NEST[..length]);
            assert_eq!(parsed.is_ok(), length == 16, "{length}");
        }
        for offset in 0..2 {
            let mut other = NEST;
            other[offset] += 1;
            assert!(RouterAd::parse(&other).is_err());
        }
    }
}
