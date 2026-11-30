//! Requests to nl80211, the kernel's interface for WiFi, and the attributes in its answers.
//!
//! The requests of wl-nl80211 0.9 are not used:
//!
//! * A list ends at the first message in which wl-nl80211 does not like an attribute. Here, only that
//!   attribute is missing.
//! * A list that the kernel could not make looks like an empty one.

use std::io;
use std::pin::pin;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::future::{Either, select};
use genetlink::{GenetlinkError, GenetlinkHandle};
use netlink_packet_core::{
    DecodeError, DefaultNla, Emitable, NLA_HEADER_SIZE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload, NlaBuffer, NlasIterator, Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};
use tokio::runtime::Handle;
use tokio::time::timeout;
use wl_nl80211::Nl80211Command;

use crate::address::MacAddress;

/// `NL80211_ATTR_IFINDEX`, the index of a network adapter.
pub(super) const IFINDEX: u16 = 3;

/// Answers that were lost never come. This does not help when the firmware of an adapter hangs: then, the
/// kernel lets the whole thread wait.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// How often to read a list that changes while it is read.
const DUMP_ATTEMPTS: u32 = 3;

/// The reason why there is no answer.
#[derive(Debug)]
pub(super) enum Failure {
    /// The kernel has no nl80211, and no module with it.
    NoWifi,
    /// The kernel refused, or cannot be asked.
    Io(io::Error),
}

impl Failure {
    /// Whether the kernel answered with this error.
    pub(super) fn is(&self, errno: i32) -> bool {
        matches!(self, Self::Io(error) if error.raw_os_error() == Some(errno))
    }

    fn other(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Io(io::Error::other(error))
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<io::ErrorKind> for Failure {
    fn from(kind: io::ErrorKind) -> Self {
        Self::Io(kind.into())
    }
}

impl From<GenetlinkError> for Failure {
    fn from(error: GenetlinkError) -> Self {
        match error {
            GenetlinkError::NetlinkError(error) => Self::Io(error),
            error => Self::other(error),
        }
    }
}

/// Whether questions can be asked here: there is a tokio runtime, and sockets can be made.
pub(super) fn check() -> io::Result<()> {
    connect().map(drop)
}

/// Asks for something of a network adapter.
pub(super) async fn get(command: Nl80211Command, index: u32) -> Result<Vec<u8>, Failure> {
    let answer = ask(command, Some(index), 0).await?;
    let first = answer.messages.into_iter().next();
    first.ok_or_else(|| Failure::other("there is no answer"))
}

/// Asks for a list of things, of one network adapter or of all.
///
/// If it changes during each of several attempts, as it can while a scan runs, this is the last attempt.
/// Then, entries may be missing or doubled.
pub(super) async fn list(
    command: Nl80211Command,
    index: Option<u32>,
) -> Result<Vec<Vec<u8>>, Failure> {
    let mut answer = ask(command, index, NLM_F_DUMP).await?;
    for _ in 1..DUMP_ATTEMPTS {
        if !answer.interrupted {
            break;
        }
        answer = ask(command, index, NLM_F_DUMP).await?;
    }
    Ok(answer.messages)
}

/// Only works in a tokio runtime.
fn connect() -> io::Result<(impl Future<Output = ()>, GenetlinkHandle)> {
    // Sockets panic without one.
    Handle::try_current().map_err(io::Error::other)?;
    let (mut connection, handle, _) = genetlink::new_connection()?;
    // The end of a list tells whether it is complete.
    connection.set_forward_done(true);
    Ok((connection, handle))
}

/// Each question has its own socket. The kernel makes only one list at a time for a socket, and refuses
/// others with `EBUSY`, even if nobody waits for the first any more. Nothing is left behind by a question that
/// fails or is given up.
async fn ask(command: Nl80211Command, index: Option<u32>, flags: u16) -> Result<Answer, Failure> {
    let (connection, handle) = connect()?;
    let exchange = pin!(timeout(
        ANSWER_TIMEOUT,
        exchange(handle, command, index, flags)
    ));
    match select(exchange, pin!(connection)).await {
        Either::Left((Ok(answer), _)) => answer,
        Either::Left((Err(_), _)) => Err(io::ErrorKind::TimedOut.into()),
        Either::Right(((), _)) => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

async fn exchange(
    mut handle: GenetlinkHandle,
    command: Nl80211Command,
    index: Option<u32>,
    flags: u16,
) -> Result<Answer, Failure> {
    if let Err(error) = handle.resolve_family::<Message>().await {
        let failure = Failure::from(error);
        return Err(if failure.is(libc::ENOENT) {
            Failure::NoWifi
        } else {
            failure
        });
    }
    let request = GenlMessage::from_payload(Message::request(command, index));
    let mut request = NetlinkMessage::from(request);
    request.header.flags = NLM_F_REQUEST | flags;

    let mut answer = Answer::default();
    let mut messages = pin!(handle.request(request).await?);
    while let Some(message) = messages.next().await {
        let message = message.map_err(Failure::other)?;
        answer.interrupted |= message.header.flags & NLM_F_DUMP_INTR != 0;
        match message.payload {
            NetlinkPayload::InnerMessage(message) => {
                answer.messages.push(message.payload.attributes);
            }
            NetlinkPayload::Done(done) if done.code < 0 => {
                return Err(from_errno(done.code).into());
            }
            NetlinkPayload::Done(_) => return Ok(answer),
            NetlinkPayload::Error(error) => return Err(from_errno(error.raw_code()).into()),
            _ => {}
        }
    }
    // Only lists have a mark at their end.
    if flags & NLM_F_DUMP == NLM_F_DUMP {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(answer)
}

/// The kernel's error numbers are negative.
fn from_errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code.saturating_neg())
}

#[derive(Debug, Default)]
struct Answer {
    /// The attributes of each message.
    messages: Vec<Vec<u8>>,
    /// Something changed in the meantime, so entries may be missing or doubled.
    interrupted: bool,
}

/// A message of nl80211 with any attributes.
#[derive(Debug, Clone)]
struct Message {
    command: u8,
    attributes: Vec<u8>,
}

impl Message {
    fn request(command: Nl80211Command, index: Option<u32>) -> Self {
        Self {
            command: command.into(),
            attributes: index
                .map(|index| attribute_bytes(IFINDEX, &index.to_ne_bytes()))
                .unwrap_or_default(),
        }
    }
}

impl GenlFamily for Message {
    fn family_name() -> &'static str {
        "nl80211"
    }

    fn command(&self) -> u8 {
        self.command
    }

    fn version(&self) -> u8 {
        1
    }
}

impl Emitable for Message {
    fn buffer_len(&self) -> usize {
        self.attributes.len()
    }

    fn emit(&self, buffer: &mut [u8]) {
        buffer.copy_from_slice(&self.attributes);
    }
}

impl ParseableParametrized<[u8], GenlHeader> for Message {
    fn parse_with_param(buffer: &[u8], header: GenlHeader) -> Result<Self, DecodeError> {
        Ok(Self {
            command: header.cmd,
            attributes: buffer.to_vec(),
        })
    }
}

/// An attribute in the kernel's form.
pub(super) fn attribute_bytes(kind: u16, value: &[u8]) -> Vec<u8> {
    let nla = DefaultNla::new(kind, value.to_vec());
    let mut bytes = vec![0; nla.buffer_len()];
    nla.emit(&mut bytes);
    bytes
}

/// The attributes of a message, or those in another attribute.
///
/// The list ends before the first that is cut off. A value of another size than expected is the same as none.
#[derive(Debug, Clone, Copy)]
pub(super) struct Attributes<'a>(pub(super) &'a [u8]);

impl<'a> Attributes<'a> {
    fn buffers(self) -> impl Iterator<Item = NlaBuffer<&'a [u8]>> {
        NlasIterator::new(self.0).map_while(Result::ok)
    }

    /// The number and value of each attribute.
    pub(super) fn iter(self) -> impl Iterator<Item = (u16, &'a [u8])> {
        self.buffers().filter_map(|nla| {
            let end = usize::from(nla.length());
            Some((nla.kind(), nla.into_inner().get(NLA_HEADER_SIZE..end)?))
        })
    }

    /// The attributes as wl-nl80211 understands them, without those that it does not.
    pub(super) fn parsed<T>(self) -> impl Iterator<Item = T>
    where
        T: Parseable<NlaBuffer<&'a [u8]>>,
    {
        self.buffers().filter_map(|nla| T::parse(&nla).ok())
    }

    pub(super) fn get(self, kind: u16) -> Option<&'a [u8]> {
        self.iter()
            .find_map(|(other, value)| (other == kind).then_some(value))
    }

    /// The attributes in an attribute. None if it is missing.
    pub(super) fn nested(self, kind: u16) -> Self {
        Self(self.get(kind).unwrap_or_default())
    }

    pub(super) fn u8(self, kind: u16) -> Option<u8> {
        Some(u8::from_ne_bytes(self.get(kind)?.try_into().ok()?))
    }

    pub(super) fn u16(self, kind: u16) -> Option<u16> {
        Some(u16::from_ne_bytes(self.get(kind)?.try_into().ok()?))
    }

    pub(super) fn u32(self, kind: u16) -> Option<u32> {
        Some(u32::from_ne_bytes(self.get(kind)?.try_into().ok()?))
    }

    pub(super) fn i32(self, kind: u16) -> Option<i32> {
        Some(i32::from_ne_bytes(self.get(kind)?.try_into().ok()?))
    }

    pub(super) fn u64(self, kind: u16) -> Option<u64> {
        Some(u64::from_ne_bytes(self.get(kind)?.try_into().ok()?))
    }

    pub(super) fn mac(self, kind: u16) -> Option<MacAddress> {
        MacAddress::from_bytes(self.get(kind)?)
    }

    /// A text, without the zero at its end.
    pub(super) fn text(self, kind: u16) -> Option<String> {
        let text = self.get(kind)?.split(|byte| *byte == 0).next()?;
        Some(String::from_utf8_lossy(text).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use wl_nl80211::Nl80211StationInfo;

    use super::*;

    #[test]
    fn attributes_are_read() {
        let bytes = [
            attribute_bytes(1, &[7]),
            attribute_bytes(2, &0x0102_0304_u32.to_ne_bytes()),
            attribute_bytes(3, &u64::MAX.to_ne_bytes()),
            attribute_bytes(4, b"wlan0\0"),
            attribute_bytes(5, &[2, 0, 0, 0, 0, 1]),
            attribute_bytes(6 | 0x8000, &attribute_bytes(9, &[1])),
            attribute_bytes(7, &(-100_i32).to_ne_bytes()),
        ]
        .concat();
        let attributes = Attributes(&bytes);
        assert_eq!(attributes.u8(1), Some(7));
        assert_eq!(attributes.u32(2), Some(0x0102_0304));
        assert_eq!(attributes.u64(3), Some(u64::MAX));
        assert_eq!(attributes.text(4).as_deref(), Some("wlan0"));
        assert_eq!(attributes.mac(5), Some(MacAddress([2, 0, 0, 0, 0, 1])));
        assert_eq!(attributes.nested(6).u8(9), Some(1));
        assert_eq!(attributes.i32(7), Some(-100));
    }

    #[test]
    fn values_of_another_size_are_missing() {
        let bytes = [attribute_bytes(1, &[7, 7]), attribute_bytes(2, &[])].concat();
        let attributes = Attributes(&bytes);
        assert_eq!(attributes.u8(1), None);
        assert_eq!(attributes.u16(2), None);
        assert_eq!(attributes.u32(1), None);
        assert_eq!(attributes.i32(1), None);
        assert_eq!(attributes.u64(1), None);
        assert_eq!(attributes.mac(1), None);
        assert_eq!(attributes.u8(2), None);
        assert_eq!(attributes.text(2).as_deref(), Some(""));
        assert_eq!(attributes.get(3), None);
        assert_eq!(attributes.nested(3).iter().count(), 0);
    }

    #[test]
    fn attributes_that_are_cut_off_do_not_hide_those_before() {
        let bytes = [attribute_bytes(1, &[7]), attribute_bytes(2, &[1, 2, 3, 4])].concat();
        for length in 0..=bytes.len() {
            let attributes = Attributes(&bytes[..length]);
            assert_eq!(attributes.u8(1).is_some(), length >= 5, "{length}");
            assert_eq!(attributes.get(2).is_some(), length == bytes.len());
        }
        for impossible in 0..4 {
            let bytes = [impossible, 0, 1, 0, 7, 0, 0, 0];
            assert_eq!(Attributes(&bytes).iter().count(), 0);
        }
    }

    #[test]
    fn attributes_that_are_malformed_do_not_hide_the_others() {
        let bytes = [
            attribute_bytes(7, &[0xd3, 1]),
            attribute_bytes(11, &5_u32.to_ne_bytes()),
        ]
        .concat();
        let parsed: Vec<_> = Attributes(&bytes).parsed::<Nl80211StationInfo>().collect();
        assert_eq!(parsed, [Nl80211StationInfo::TxRetries(5)]);
    }
}
