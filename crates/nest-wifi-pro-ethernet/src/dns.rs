//! Multicast DNS: what devices offer on the local network, and what they look for.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::bytes::Reader;
use crate::frame::Malformed;

/// The longest name that the protocol allows.
const LONGEST_NAME: usize = 255;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;

/// The service whose instances are the services of the network.
const SERVICE_LIST: &str = "_dns-sd._udp";

/// A name, as its labels. Labels can have any characters, dots included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name(pub Vec<String>);

impl Name {
    /// The kind of service that the name is about, such as `_matter._tcp`, in lower case.
    ///
    /// Leaves out the name of the instance, which can identify a device or its owner.
    #[must_use]
    pub fn service(&self) -> Option<String> {
        let labels = &self.0;
        labels.iter().zip(labels.iter().skip(1)).find_map(|pair| {
            let (service, protocol) = (pair.0.to_lowercase(), pair.1.to_lowercase());
            let found = service.starts_with('_') && matches!(protocol.as_str(), "_tcp" | "_udp");
            found.then(|| format!("{service}.{protocol}"))
        })
    }
}

/// What a record says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordData {
    /// The name points to another one, such as from a service to an instance of it.
    Pointer(Name),
    /// Where an instance of a service is.
    Server {
        /// The port.
        port: u16,
        /// The host.
        host: Name,
    },
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address.
    Ipv6(Ipv6Addr),
    /// Something else.
    Other,
}

/// A record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record {
    /// What the record is about.
    pub name: Name,
    /// How long the record is valid. 0 takes it back.
    pub ttl_seconds: u32,
    /// What it says.
    pub data: RecordData,
}

/// A service on offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The kind of service, such as `_matter._tcp`.
    pub service: String,
    /// The port, if the record has it.
    pub port: Option<u16>,
}

/// A message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DnsMessage {
    /// Whether this answers. Questions have records too: what the asker already knows.
    pub is_response: bool,
    /// The names that are asked for.
    pub questions: Vec<Name>,
    /// All records.
    pub records: Vec<Record>,
    /// Whether the message was read up to its end. The rest of it is wrong or cut off otherwise.
    pub is_complete: bool,
}

impl DnsMessage {
    /// Parses a UDP payload.
    ///
    /// # Errors
    ///
    /// When the header is cut off. Keeps what comes before other mistakes.
    pub fn parse(payload: &[u8]) -> Result<Self, Malformed> {
        let mut reader = Reader::new(payload);
        let mut header = || {
            let _id = reader.u16()?;
            let flags = reader.u16()?;
            let questions = reader.u16()?;
            let records = [reader.u16()?, reader.u16()?, reader.u16()?];
            Some((flags, questions, records))
        };
        let (flags, questions, records) =
            header().ok_or(Malformed::new("mDNS", "it is too short"))?;
        let mut message = Self {
            is_response: flags & 0x8000 != 0,
            questions: Vec::new(),
            records: Vec::new(),
            is_complete: false,
        };
        let records = records.into_iter().map(u32::from).sum();
        message.is_complete = message
            .read(payload, &mut reader, questions, records)
            .is_some();
        Ok(message)
    }

    /// `None` at the first mistake.
    fn read<'a>(
        &mut self,
        message: &'a [u8],
        reader: &mut Reader<'a>,
        questions: u16,
        records: u32,
    ) -> Option<()> {
        for _ in 0..questions {
            let name = read_name(message, reader)?;
            let _type_and_class: [u8; 4] = reader.array()?;
            self.questions.push(name);
        }
        for _ in 0..records {
            self.records.push(read_record(message, reader)?);
        }
        Some(())
    }

    /// The services that this message offers.
    #[must_use]
    pub fn offers(&self) -> Vec<Offer> {
        if !self.is_response {
            return Vec::new();
        }
        self.records
            .iter()
            .filter(|record| record.ttl_seconds > 0)
            .filter_map(|record| {
                let service = record.name.service()?;
                let (service, port) = match &record.data {
                    RecordData::Pointer(target) if service == SERVICE_LIST => {
                        (target.service()?, None)
                    }
                    _ if service == SERVICE_LIST => return None,
                    RecordData::Server { port, .. } => (service, Some(*port)),
                    _ => (service, None),
                };
                Some(Offer { service, port })
            })
            .collect()
    }

    /// The services that this message asks for.
    #[must_use]
    pub fn asks_for(&self) -> Vec<String> {
        if self.is_response {
            return Vec::new();
        }
        self.questions.iter().filter_map(Name::service).collect()
    }
}

fn read_record<'a>(message: &'a [u8], reader: &mut Reader<'a>) -> Option<Record> {
    let name = read_name(message, reader)?;
    let kind = reader.u16()?;
    let _class = reader.u16()?;
    let ttl_seconds = reader.u32()?;
    let length = reader.u16()?;
    let mut data = Reader::new(reader.bytes(usize::from(length))?);
    // A record with wrong data does not make the others wrong.
    let data = match kind {
        TYPE_A => data.array::<4>().map(|it| RecordData::Ipv4(it.into())),
        TYPE_AAAA => data.array::<16>().map(|it| RecordData::Ipv6(it.into())),
        TYPE_PTR => read_name(message, &mut data).map(RecordData::Pointer),
        TYPE_SRV => read_server(message, &mut data),
        _ => None,
    };
    Some(Record {
        name,
        ttl_seconds,
        data: data.unwrap_or(RecordData::Other),
    })
}

fn read_server<'a>(message: &'a [u8], data: &mut Reader<'a>) -> Option<RecordData> {
    let _priority_and_weight: [u8; 4] = data.array()?;
    Some(RecordData::Server {
        port: data.u16()?,
        host: read_name(message, data)?,
    })
}

/// Reads a name. The rest of it can be elsewhere in the message.
fn read_name<'a>(message: &'a [u8], reader: &mut Reader<'a>) -> Option<Name> {
    let mut labels = Vec::new();
    // The empty label at the end counts.
    let mut length = 1;
    let mut here = *reader;
    // Each pointer has to lead further back than the one before, so there is an end.
    let mut limit = message.len();
    let mut jumped = false;
    loop {
        let first = here.u8()?;
        match first >> 6 {
            0 if first == 0 => break,
            0 => {
                let label = here.bytes(usize::from(first))?;
                length += label.len() + 1;
                if length > LONGEST_NAME {
                    return None;
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
            }
            0b11 => {
                let offset = usize::from(u16::from_be_bytes([first & 0x3f, here.u8()?]));
                if !jumped {
                    *reader = here;
                    jumped = true;
                }
                if offset >= limit {
                    return None;
                }
                limit = offset;
                here = Reader::new(message.get(offset..)?);
            }
            _ => return None,
        }
    }
    if !jumped {
        *reader = here;
    }
    Some(Name(labels))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name of `_matter._tcp.local`, at offset 12 of messages.
    const MATTER: &[u8] = b"\x07_matter\x04_tcp\x05local\x00";

    fn message(flags: u16, questions: u16, answers: u16, rest: &[u8]) -> Vec<u8> {
        let mut message = vec![0, 0];
        for number in [flags, questions, answers, 0, 0] {
            message.extend(number.to_be_bytes());
        }
        message.extend(rest);
        message
    }

    /// An answer like those of a Nest WiFi router: where a Matter service is, with a made-up name.
    fn answer() -> Vec<u8> {
        let mut rest = b"\x08instance\x07_matter\x04_tcp\x05local\x00".to_vec();
        rest.extend([0, 33, 0x80, 1, 0, 0, 0, 120, 0, 13, 0, 0, 0, 0]);
        rest.extend(5540_u16.to_be_bytes());
        // The host, in the domain at offset 12 + 9 + 8 + 5.
        rest.extend(b"\x04host\xc0\x22");
        // The host's address. The name is the one in the record before.
        let host = 12 + rest.len() - 7;
        rest.extend([0xc0, u8::try_from(host).unwrap()]);
        rest.extend([0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 0, 2, 1]);
        message(0x8400, 0, 2, &rest)
    }

    #[test]
    fn answers_are_read_with_compressed_names() {
        let parsed = DnsMessage::parse(&answer()).unwrap();
        assert!(parsed.is_complete && parsed.is_response);
        let host = Name(vec!["host".into(), "local".into()]);
        assert_eq!(
            parsed.records[0].data,
            RecordData::Server {
                port: 5540,
                host: host.clone(),
            }
        );
        assert_eq!(parsed.records[1].name, host);
        assert_eq!(
            parsed.records[1].data,
            RecordData::Ipv4(Ipv4Addr::new(192, 0, 2, 1))
        );
        assert_eq!(
            parsed.offers(),
            [Offer {
                service: "_matter._tcp".into(),
                port: Some(5540),
            }]
        );
    }

    #[test]
    fn questions_are_not_offers() {
        let mut rest = MATTER.to_vec();
        rest.extend([0, 12, 0, 1]);
        // What the asker already knows.
        rest.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12]);
        let parsed = DnsMessage::parse(&message(0, 1, 1, &rest)).unwrap();
        assert!(parsed.is_complete);
        assert_eq!(parsed.records.len(), 1);
        assert!(parsed.offers().is_empty());
        assert_eq!(parsed.asks_for(), ["_matter._tcp"]);
    }

    #[test]
    fn names_are_compared_without_case_and_as_a_whole() {
        let name = |text: &str| Name(text.split('.').map(str::to_owned).collect()).service();
        assert_eq!(name("_MATTER._TCP.local").unwrap(), "_matter._tcp");
        assert_eq!(name("x._matterc._udp.local").unwrap(), "_matterc._udp");
        assert_eq!(name("_i1._sub._matter._tcp.local").unwrap(), "_matter._tcp");
        assert_eq!(name("_matter.local"), None);
        assert_eq!(name("host.local"), None);
        assert_eq!(Name(Vec::new()).service(), None);
    }

    #[test]
    fn what_is_taken_back_is_not_on_offer() {
        let mut goodbye = answer();
        // The time to live of the first record.
        let offset = 12 + 9 + 8 + 5 + 7 + 4 + 3;
        assert_eq!(goodbye[offset], 120);
        goodbye[offset] = 0;
        assert!(DnsMessage::parse(&goodbye).unwrap().offers().is_empty());
    }

    #[test]
    fn the_list_of_services_offers_what_it_lists() {
        let mut rest = b"\x09_services\x07_dns-sd\x04_udp\x05local\x00".to_vec();
        rest.extend([0, 12, 0, 1, 0, 0, 0, 10, 0, 20]);
        rest.extend(MATTER);
        let parsed = DnsMessage::parse(&message(0x8400, 0, 1, &rest)).unwrap();
        assert_eq!(parsed.offers()[0].service, "_matter._tcp");
        // Data that is not a name, as it is one byte short.
        rest.pop();
        let length = rest.len() - 20;
        rest[length] = 19;
        let parsed = DnsMessage::parse(&message(0x8400, 0, 1, &rest)).unwrap();
        assert!(parsed.is_complete && parsed.offers().is_empty());
    }

    #[test]
    fn pointers_cannot_lead_in_circles() {
        for pointer in [
            // To itself, to another pointer that leads back, and past the end.
            [0xc0, 12, 0, 0],
            [0xc0, 14, 0xc0, 12],
            [0xff, 0xff, 0, 0],
        ] {
            let parsed = DnsMessage::parse(&message(0x8400, 0, 1, &pointer)).unwrap();
            assert!(!parsed.is_complete, "{pointer:x?}");
        }
        // Labels of reserved types.
        for first in [0x40, 0x80] {
            let parsed = DnsMessage::parse(&message(0x8400, 1, 0, &[first, 0])).unwrap();
            assert!(!parsed.is_complete);
        }
    }

    #[test]
    fn names_are_limited() {
        let name = |labels: usize, last: usize| {
            let mut rest = Vec::new();
            for _ in 0..labels {
                rest.push(63);
                rest.extend([b'a'; 63]);
            }
            rest.push(u8::try_from(last).unwrap());
            rest.extend(vec![b'a'; last]);
            rest.extend([0, 0, 12, 0, 1]);
            DnsMessage::parse(&message(0, 1, 0, &rest)).unwrap()
        };
        assert!(name(3, 61).is_complete);
        assert!(!name(3, 62).is_complete);
    }

    #[test]
    fn what_comes_before_a_mistake_is_kept() {
        let whole = answer();
        for length in 0..12 {
            assert!(DnsMessage::parse(&whole[..length]).is_err(), "{length}");
        }
        for length in 12..whole.len() {
            let parsed = DnsMessage::parse(&whole[..length]).unwrap();
            assert!(!parsed.is_complete, "{length}");
        }
        let cut = DnsMessage::parse(&whole[..whole.len() - 1]).unwrap();
        assert_eq!(cut.offers().len(), 1);
    }
}
