//! Address Resolution Protocol: who has which IPv4 address.

use std::net::Ipv4Addr;

use crate::bytes::Reader;
use crate::frame::Malformed;
use crate::mac::Mac;

/// An ARP message about IPv4 on Ethernet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Arp {
    /// The operation: 1 for a request, 2 for a reply.
    pub operation: u16,
    /// The sender's Ethernet address.
    pub sender_mac: Mac,
    /// The sender's IPv4 address. 0.0.0.0 in a probe.
    pub sender: Ipv4Addr,
    /// The IPv4 address that is asked for, or whom a reply is for.
    pub target: Ipv4Addr,
}

impl Arp {
    /// Parses what follows the Ethernet header.
    ///
    /// # Errors
    ///
    /// When this is not ARP for IPv4 on Ethernet, or is cut off.
    pub fn parse(payload: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new(payload);
        let too_short = Malformed::new("ARP", "it is too short");
        let kind: [u8; 6] = reader.array().ok_or(too_short)?;
        // Ethernet, IPv4, and the lengths of their addresses.
        if kind != [0, 1, 8, 0, 6, 4] {
            return Err(Malformed::new("ARP", "it is not for IPv4 on Ethernet"));
        }
        let mut read = || {
            let operation = reader.u16()?;
            let sender_mac = Mac(reader.array()?);
            let sender = Ipv4Addr::from(reader.array::<4>()?);
            let _target_mac: [u8; 6] = reader.array()?;
            let target = Ipv4Addr::from(reader.array::<4>()?);
            Some(Self {
                operation,
                sender_mac,
                sender,
                target,
            })
        };
        read().ok_or(too_short)
    }

    /// What the message is for.
    #[must_use]
    pub fn purpose(&self) -> &'static str {
        match self.operation {
            _ if self.sender.is_unspecified() => "ARP probe",
            _ if self.sender == self.target => "ARP announcement",
            1 => "ARP request",
            2 => "ARP reply",
            _ => "other ARP",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request, without the padding.
    const REQUEST: [u8; 28] = [
        0, 1, 8, 0, 6, 4, 0, 1, // request
        0xb8, 0x7b, 0xd4, 0, 0, 1, 192, 0, 2, 1, // sender
        0, 0, 0, 0, 0, 0, 192, 0, 2, 28, // target
    ];

    #[test]
    fn requests_and_replies_are_told_apart() {
        let arp = Arp::parse(&REQUEST).unwrap();
        assert_eq!(arp.sender, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(arp.target, Ipv4Addr::new(192, 0, 2, 28));
        assert_eq!(arp.sender_mac, Mac([0xb8, 0x7b, 0xd4, 0, 0, 1]));
        assert_eq!(arp.purpose(), "ARP request");
        let purpose = |change: fn(&mut [u8; 28])| {
            let mut changed = REQUEST;
            change(&mut changed);
            Arp::parse(&changed).unwrap().purpose()
        };
        assert_eq!(purpose(|arp| arp[7] = 2), "ARP reply");
        assert_eq!(purpose(|arp| arp[7] = 9), "other ARP");
        assert_eq!(purpose(|arp| arp[14..18].fill(0)), "ARP probe");
        assert_eq!(purpose(|arp| arp[27] = 1), "ARP announcement");
    }

    #[test]
    fn other_payloads_are_refused() {
        for length in 0..REQUEST.len() {
            assert!(Arp::parse(&REQUEST[..length]).is_err(), "{length}");
        }
        for offset in 0..6 {
            let mut changed = REQUEST;
            changed[offset] ^= 0x10;
            let error = Arp::parse(&changed).unwrap_err();
            assert!(error.why.contains("IPv4 on Ethernet"), "{offset}");
        }
    }
}
