//! Simple Service Discovery Protocol: how routers announce that they forward ports.

use crate::frame::Malformed;

/// Values that are longer are cut. They are only shown.
const LONGEST_VALUE: usize = 200;

/// A kind of message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SsdpKind {
    /// Something is there, or goes away.
    Announcement,
    /// Somebody looks for something.
    Search,
    /// An answer to a search.
    Response,
}

/// A message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ssdp {
    /// The kind of message.
    pub kind: SsdpKind,
    /// What is announced or looked for: the `NT` or `ST` header.
    pub target: Option<String>,
    /// The software that announces or answers.
    pub server: Option<String>,
    /// Whether an announcement takes itself back.
    pub is_goodbye: bool,
}

impl Ssdp {
    /// Parses a UDP payload.
    ///
    /// # Errors
    ///
    /// When the first line is not known.
    pub fn parse(payload: &[u8]) -> Result<Self, Malformed> {
        let text = String::from_utf8_lossy(payload);
        let mut lines = text.lines();
        let first = lines.next().unwrap_or_default();
        let kind = if first.starts_with("NOTIFY ") {
            SsdpKind::Announcement
        } else if first.starts_with("M-SEARCH ") {
            SsdpKind::Search
        } else if first.starts_with("HTTP/1.") {
            SsdpKind::Response
        } else {
            return Err(Malformed::new("SSDP", "the first line is not known"));
        };
        let mut message = Self {
            kind,
            target: None,
            server: None,
            is_goodbye: false,
        };
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                if line.trim().is_empty() {
                    break;
                }
                continue;
            };
            let name = name.trim();
            let value: String = value.trim().chars().take(LONGEST_VALUE).collect();
            let is = |other: &str| name.eq_ignore_ascii_case(other);
            if is("NT") || is("ST") {
                message.target.get_or_insert(value);
            } else if is("SERVER") {
                message.server.get_or_insert(value);
            } else if is("NTS") {
                message.is_goodbye = value.eq_ignore_ascii_case("ssdp:byebye");
            }
        }
        Ok(message)
    }

    /// What the message is for, to tell the messages of a burst apart.
    ///
    /// Leaves out what can identify a device or its owner: everything but the names that UPnP gives to kinds of
    /// devices and services.
    #[must_use]
    pub fn purpose(&self) -> String {
        let verb = match self.kind {
            SsdpKind::Announcement if self.is_goodbye => "SSDP goodbye",
            SsdpKind::Announcement => "SSDP announcement",
            SsdpKind::Search => "SSDP search",
            SsdpKind::Response => "SSDP response",
        };
        let Some(target) = &self.target else {
            return verb.to_owned();
        };
        let scheme = target
            .split(':')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match scheme.as_str() {
            "urn" | "upnp" | "ssdp" if !has_uuid(target) => format!("{verb}: {target}"),
            "urn" | "upnp" | "ssdp" | "uuid" => format!("{verb}: {scheme}"),
            _ => format!("{verb}: other"),
        }
    }
}

/// Whether there is something like `01234567-89ab-cdef-0123-456789abcdef`, with or without hyphens.
fn has_uuid(text: &str) -> bool {
    let mut digits = 0;
    text.bytes().any(|byte| {
        digits = match byte {
            b'-' => digits,
            _ if byte.is_ascii_hexdigit() => digits + 1,
            _ => 0,
        };
        digits >= 32
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The announcement of a Nest WiFi router, with made-up identifiers.
    const NOTIFY: &str = "NOTIFY * HTTP/1.1\r\n\
        HOST: 239.255.255.250:1900\r\n\
        CACHE-CONTROL: max-age=120\r\n\
        LOCATION: http://192.0.2.1:5000/rootDesc.xml\r\n\
        SERVER: Debian/rodete UPnP/1.1 MiniUPnPd/1.9\r\n\
        NT: upnp:rootdevice\r\n\
        USN: uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice\r\n\
        NTS: ssdp:alive\r\n\
        OPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n\
        01-NLS: 1\r\n\
        BOOTID.UPNP.ORG: 1\r\n\
        CONFIGID.UPNP.ORG: 1337\r\n\r\n";

    #[test]
    fn announcements_name_their_server() {
        let parsed = Ssdp::parse(NOTIFY.as_bytes()).unwrap();
        assert_eq!(
            parsed,
            Ssdp {
                kind: SsdpKind::Announcement,
                target: Some("upnp:rootdevice".into()),
                server: Some("Debian/rodete UPnP/1.1 MiniUPnPd/1.9".into()),
                is_goodbye: false,
            }
        );
        assert_eq!(parsed.purpose(), "SSDP announcement: upnp:rootdevice");
    }

    #[test]
    fn searches_and_answers_are_told_apart() {
        let search = b"M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n";
        let search = Ssdp::parse(search).unwrap();
        assert_eq!(
            (search.kind, search.server.as_deref()),
            (SsdpKind::Search, None)
        );
        assert_eq!(search.purpose(), "SSDP search: ssdp:all");
        let response = Ssdp::parse(b"HTTP/1.1 200 OK\r\nst:uuid:1\r\nserver:x\r\n").unwrap();
        assert_eq!(response.kind, SsdpKind::Response);
        assert_eq!(response.purpose(), "SSDP response: uuid");
        assert_eq!(response.target.as_deref(), Some("uuid:1"));
        let goodbye = NOTIFY.replace("ssdp:alive", "ssdp:byebye");
        let goodbye = Ssdp::parse(goodbye.as_bytes()).unwrap();
        assert!(goodbye.purpose().starts_with("SSDP goodbye"));
    }

    #[test]
    fn identifiers_are_left_out_of_purposes() {
        let purpose = |target: &str| {
            let message = format!("NOTIFY * HTTP/1.1\r\nNT: {target}\r\n\r\n");
            Ssdp::parse(message.as_bytes()).unwrap().purpose()
        };
        let uuid = "01234567-0000-4000-8000-000000000001";
        for (target, shown) in [
            (format!("uuid:{uuid}"), "uuid"),
            (format!("UUID:{uuid}"), "uuid"),
            (format!("urn:x:{uuid}"), "urn"),
            (format!("URN:x:{}", uuid.replace('-', "")), "urn"),
            (uuid.to_owned(), "other"),
            ("roku:private".to_owned(), "other"),
            (String::new(), "other"),
            ("ssdp:all".to_owned(), "ssdp:all"),
        ] {
            assert_eq!(purpose(&target), format!("SSDP announcement: {shown}"));
        }
        let gateway = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
        assert!(purpose(gateway).ends_with(gateway));
        let service = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1";
        assert!(purpose(service).ends_with(service));
    }

    #[test]
    fn odd_bytes_do_not_hide_a_message() {
        let mut odd = NOTIFY.as_bytes().to_vec();
        odd.splice(19..19, *b"X: \xff\xfe\r\n");
        assert!(Ssdp::parse(&odd).unwrap().server.is_some());
        // Not the header's name, though it is in upper case.
        let odd = "NOTIFY * HTTP/1.1\r\n\u{17f}ERVER: x\r\n";
        assert_eq!(Ssdp::parse(odd.as_bytes()).unwrap().server, None);
        // The first one counts, up to the empty line, and it is not endless.
        let long = format!(
            "NOTIFY * HTTP/1.1\nserver: {}\nServer: b\n\nNT: c",
            "a".repeat(900)
        );
        let parsed = Ssdp::parse(long.as_bytes()).unwrap();
        assert_eq!(parsed.server.unwrap(), "a".repeat(LONGEST_VALUE));
        assert_eq!(parsed.target, None);
    }

    #[test]
    fn other_payloads_are_refused() {
        for payload in [&b""[..], b"\xff", b"GET / HTTP/1.1\r\n"] {
            assert!(Ssdp::parse(payload).is_err(), "{payload:?}");
        }
        for length in 0..NOTIFY.len() {
            let _ = Ssdp::parse(&NOTIFY.as_bytes()[..length]);
        }
    }
}
