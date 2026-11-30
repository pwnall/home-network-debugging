//! DHCP for IPv4, and the probe that Nest WiFi units send with it.

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::bytes::Reader;
use crate::frame::Malformed;
use crate::mac::Mac;

/// What Nest WiFi units put into the server name of their probes. The spelling is theirs.
pub const PROBE_NAME: &[u8] = b"gwifi_rouge_dhcp_detection";

/// What options start with.
const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

const OPTION_PAD: u8 = 0;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_SERVER: u8 = 54;
const OPTION_END: u8 = 255;

/// A kind of DHCP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum DhcpKind {
    Discover,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
    /// Another kind.
    Other(u8),
}

impl From<u8> for DhcpKind {
    fn from(kind: u8) -> Self {
        match kind {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            other => Self::Other(other),
        }
    }
}

/// A DHCP message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dhcp {
    /// Whether this comes from a server.
    pub is_reply: bool,
    /// The kind of message. `None` in BOOTP, which DHCP is based on.
    pub kind: Option<DhcpKind>,
    /// The transaction's ID.
    pub transaction: u32,
    /// The client's Ethernet address.
    pub client: Option<Mac>,
    /// Whether answers should be broadcasts.
    pub wants_broadcast: bool,
    /// The server that the message is from, or meant for.
    pub server: Option<Ipv4Addr>,
    /// Whether this is the probe by which Nest WiFi units look for other DHCP servers.
    pub is_probe: bool,
}

impl Dhcp {
    /// Parses a UDP payload.
    ///
    /// # Errors
    ///
    /// When this is not a DHCP message, or is cut off.
    pub fn parse(payload: &[u8]) -> Result<Self, Malformed> {
        Self::read(payload).ok_or(Malformed::new("DHCP", "it is too short"))?
    }

    /// `None` if the fixed part is cut off.
    fn read(payload: &[u8]) -> Option<Result<Self, Malformed>> {
        let mut reader = Reader::new(payload);
        let operation = reader.u8()?;
        let hardware = reader.u8()?;
        let hardware_length = reader.u8()?;
        let _hops = reader.u8()?;
        let transaction = reader.u32()?;
        let _seconds = reader.u16()?;
        let flags = reader.u16()?;
        let _addresses: [u8; 16] = reader.array()?;
        let client: [u8; 6] = reader.array()?;
        let _client_padding: [u8; 10] = reader.array()?;
        let server_name: [u8; 64] = reader.array()?;
        let _file: [u8; 128] = reader.array()?;
        if !matches!(operation, 1 | 2) {
            return Some(Err(Malformed::new(
                "DHCP",
                "it is neither a request nor a reply",
            )));
        }
        let is_reply = operation == 2;
        let options = match Options::read(reader) {
            Ok(options) => options,
            Err(error) => return Some(Err(error)),
        };
        Some(Ok(Self {
            is_reply,
            kind: options.kind,
            transaction,
            client: (hardware == 1 && hardware_length == 6).then_some(Mac(client)),
            wants_broadcast: flags & 0x8000 != 0,
            server: options.server,
            is_probe: !is_reply
                && options.kind == Some(DhcpKind::Discover)
                && server_name.starts_with(PROBE_NAME),
        }))
    }

    /// What the message is for.
    #[must_use]
    pub const fn purpose(&self) -> &'static str {
        match self.kind {
            _ if self.is_probe => "DHCP probe",
            Some(DhcpKind::Discover) => "DHCP discover",
            Some(DhcpKind::Offer) => "DHCP offer",
            Some(DhcpKind::Request) => "DHCP request",
            Some(DhcpKind::Decline) => "DHCP decline",
            Some(DhcpKind::Ack) => "DHCP ack",
            Some(DhcpKind::Nak) => "DHCP nak",
            Some(DhcpKind::Release) => "DHCP release",
            Some(DhcpKind::Inform) => "DHCP inform",
            Some(DhcpKind::Other(_)) => "other DHCP",
            None => "BOOTP",
        }
    }

    /// Whether a DHCP server sent this.
    #[must_use]
    pub const fn is_from_server(&self) -> bool {
        self.is_reply
            && matches!(
                self.kind,
                Some(DhcpKind::Offer | DhcpKind::Ack | DhcpKind::Nak)
            )
    }

    /// The unit's clock when it sent a probe, read from the transaction's ID.
    ///
    /// The two IDs that were looked at were the time of the probe in seconds since 1970. Whether that is
    /// always so is not known, so compare the result with the time of the frame.
    #[must_use]
    pub fn probe_clock(&self) -> Option<SystemTime> {
        self.is_probe
            .then(|| UNIX_EPOCH + Duration::from_secs(u64::from(self.transaction)))
    }
}

#[derive(Debug, Default)]
struct Options {
    kind: Option<DhcpKind>,
    server: Option<Ipv4Addr>,
}

impl Options {
    fn read(mut reader: Reader<'_>) -> Result<Self, Malformed> {
        let mut options = Self::default();
        // BOOTP has no options, or other ones.
        if reader.array() != Some(COOKIE) {
            return Ok(options);
        }
        let cut_off = Malformed::new("DHCP", "an option is cut off");
        while let Some(code) = reader.u8() {
            match code {
                OPTION_PAD => continue,
                OPTION_END => break,
                _ => {}
            }
            let length = reader.u8().ok_or(cut_off)?;
            let value = reader.bytes(usize::from(length)).ok_or(cut_off)?;
            match (code, value) {
                (OPTION_MESSAGE_TYPE, &[kind]) => options.kind = Some(kind.into()),
                (OPTION_SERVER, &[a, b, c, d]) => {
                    options.server = Some(Ipv4Addr::new(a, b, c, d));
                }
                _ => {}
            }
        }
        Ok(options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe of a Nest WiFi unit, with a made-up address and time.
    fn probe() -> Vec<u8> {
        let mut probe = vec![1, 1, 6, 0];
        probe.extend(1_700_000_000_u32.to_be_bytes());
        probe.extend([0, 1, 0x80, 0]);
        probe.extend([0; 16]);
        probe.extend([0xb8, 0x7b, 0xd4, 0, 0, 1]);
        probe.extend([0; 10]);
        probe.extend(PROBE_NAME);
        probe.resize(236, 0);
        probe.extend(COOKIE);
        probe.extend([53, 1, 1, 255]);
        probe
    }

    #[test]
    fn probes_are_recognized() {
        assert_eq!(probe().len(), 244);
        let dhcp = Dhcp::parse(&probe()).unwrap();
        assert_eq!(
            dhcp,
            Dhcp {
                is_reply: false,
                kind: Some(DhcpKind::Discover),
                transaction: 1_700_000_000,
                client: Some(Mac([0xb8, 0x7b, 0xd4, 0, 0, 1])),
                wants_broadcast: true,
                server: None,
                is_probe: true,
            }
        );
        assert_eq!(dhcp.purpose(), "DHCP probe");
        assert_eq!(
            dhcp.probe_clock(),
            Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        );
    }

    #[test]
    fn only_discovers_with_the_name_are_probes() {
        let changed = |change: fn(&mut Vec<u8>)| {
            let mut probe = probe();
            change(&mut probe);
            Dhcp::parse(&probe).unwrap()
        };
        let request = changed(|probe| probe[242] = 3);
        assert_eq!(
            (request.is_probe, request.purpose()),
            (false, "DHCP request")
        );
        assert_eq!(request.probe_clock(), None);
        let other = changed(|probe| probe[44] = b'h');
        assert_eq!((other.is_probe, other.purpose()), (false, "DHCP discover"));
        let bootp = changed(|probe| probe[236] = 0);
        assert_eq!((bootp.is_probe, bootp.purpose()), (false, "BOOTP"));
        let token_ring = changed(|probe| probe[1] = 6);
        assert_eq!(token_ring.client, None);
    }

    #[test]
    fn servers_say_who_they_are() {
        let mut offer = probe();
        offer[0] = 2;
        offer.truncate(240);
        offer.extend([0, 53, 1, 2, 54, 4, 192, 0, 2, 1, 255, 99]);
        let offer = Dhcp::parse(&offer).unwrap();
        assert!(offer.is_from_server() && !offer.is_probe);
        assert_eq!(offer.server, Some(Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[test]
    fn cut_off_messages_are_refused() {
        let probe = probe();
        for length in 0..236 {
            let error = Dhcp::parse(&probe[..length]).unwrap_err();
            assert_eq!(error.why, "it is too short", "{length}");
        }
        for length in 236..=240 {
            assert_eq!(Dhcp::parse(&probe[..length]).unwrap().kind, None);
        }
        for length in 241..243 {
            let error = Dhcp::parse(&probe[..length]).unwrap_err();
            assert_eq!(error.why, "an option is cut off", "{length}");
        }
        // Without the end of the options.
        assert!(Dhcp::parse(&probe[..243]).unwrap().is_probe);
        let mut neither = probe;
        neither[0] = 3;
        assert!(Dhcp::parse(&neither).is_err());
    }
}
