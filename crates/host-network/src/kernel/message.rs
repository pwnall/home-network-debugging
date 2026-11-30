//! Requests to the kernel, and messages from it.
//!
//! The crates that read such messages give up on all of a message when they cannot read one attribute of
//! it. An adapter would then be missing from the list, with no trace but a line in a log. A [`Message`] goes
//! without the attribute instead, and is never dropped.
//!
//! Attributes that nothing here needs are not read at all. Among them are the settings of dozens of kinds of
//! virtual adapters and tunnels, which take most of the code of these crates. A panic there would end the task
//! that reads the socket.

use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures_util::{Stream, StreamExt};
use netlink_packet_core::{
    NLA_ALIGNTO, NLA_HEADER_SIZE, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_MULTIPART, NLM_F_REQUEST,
    NetlinkDeserializable, NetlinkHeader, NetlinkMessage, NetlinkPayload, NetlinkSerializable,
    NlasIterator,
};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::proto::{ConnectionHandle, new_connection};
use rtnetlink::sys::{SocketAddr, protocols::NETLINK_ROUTE};
use tokio::sync::Mutex;
use tokio::time::{sleep, timeout};

use crate::error::{Error, Result};

/// How long the kernel can take for a reply. It takes milliseconds, if the computer is not overloaded.
const REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// How often a list is requested if it changes while the kernel sends it.
const DUMP_ATTEMPTS: u32 = 20;

/// The pause after the first attempt. The ones after later attempts are longer.
const DUMP_PAUSE: Duration = Duration::from_millis(5);

/// A message from the kernel, or to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Message {
    /// When it was read from the socket.
    pub received: SystemTime,
    /// What it says.
    pub body: Body,
}

/// What a message says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Body {
    /// Everything that is needed and can be read.
    Known(RouteNetlinkMessage),
    /// Nothing that can be read.
    Unknown {
        /// The number of the kind of message.
        message_type: u16,
    },
}

impl Message {
    /// A message that was received just now, or is to be sent.
    pub fn new(body: Body) -> Self {
        Self {
            received: SystemTime::now(),
            body,
        }
    }
}

impl NetlinkDeserializable for Message {
    type Error = Infallible;

    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> std::result::Result<Self, Infallible> {
        Ok(Self::new(read_message(header, payload).map_or(
            Body::Unknown {
                message_type: header.message_type,
            },
            Body::Known,
        )))
    }
}

impl NetlinkSerializable for Message {
    fn message_type(&self) -> u16 {
        match &self.body {
            Body::Known(message) => message.message_type(),
            Body::Unknown { message_type } => *message_type,
        }
    }

    fn buffer_len(&self) -> usize {
        match &self.body {
            Body::Known(message) => message.buffer_len(),
            Body::Unknown { .. } => 0,
        }
    }

    fn serialize(&self, buffer: &mut [u8]) {
        if let Body::Known(message) = &self.body {
            message.serialize(buffer);
        }
    }
}

/// Reads a message without the attributes that are not needed or cannot be read. `None` if it has no fixed part.
fn read_message(header: &NetlinkHeader, payload: &[u8]) -> Option<RouteNetlinkMessage> {
    let kind = header.message_type;
    let (fixed, attributes) = payload.split_at_checked(fixed_length(kind)?)?;
    let read =
        |attributes: &[u8]| RouteNetlinkMessage::deserialize(header, &[fixed, attributes].concat());
    let attributes = needed_attributes(kind, attributes);
    if let Ok(message) = read(&attributes.concat()) {
        return Some(message);
    }
    // How an attribute is read can depend on others, so one that is fine on its own can still be too much.
    let mut readable = Vec::new();
    for attribute in attributes {
        let length = readable.len();
        readable.extend(attribute);
        if read(&readable).is_err() {
            readable.truncate(length);
        }
    }
    read(&readable).ok()
}

/// How many bytes come before the attributes of a message.
fn fixed_length(message_type: u16) -> Option<usize> {
    match subject(message_type) {
        libc::RTM_NEWLINK => Some(16),
        libc::RTM_NEWADDR => Some(8),
        libc::RTM_NEWROUTE | libc::RTM_NEWNEIGH | libc::RTM_NEWRULE => Some(12),
        _ => None,
    }
}

/// What a message is about. Messages about the same thing have consecutive numbers: new, deleted, get, set.
const fn subject(message_type: u16) -> u16 {
    message_type & !3
}

/// How much of an attribute is needed.
enum Need {
    Nothing,
    All,
    /// The attributes of one kind in it.
    Inner(u16),
    /// What its next hops are.
    NextHops,
}

/// The number of the maximum transmission unit among a route's metrics.
const RTAX_MTU: u16 = 2;

fn need(message_type: u16, attribute: u16) -> Need {
    match (subject(message_type), attribute) {
        (libc::RTM_NEWLINK, libc::IFLA_LINKINFO) => Need::Inner(libc::IFLA_INFO_KIND),
        (libc::RTM_NEWLINK, libc::IFLA_PROP_LIST) => Need::Inner(libc::IFLA_ALT_IFNAME),
        (libc::RTM_NEWROUTE, libc::RTA_METRICS) => Need::Inner(RTAX_MTU),
        (libc::RTM_NEWROUTE, libc::RTA_MULTIPATH) => Need::NextHops,
        (
            libc::RTM_NEWLINK,
            libc::IFLA_ADDRESS
            | libc::IFLA_IFNAME
            | libc::IFLA_MTU
            | libc::IFLA_QDISC
            | libc::IFLA_OPERSTATE
            | libc::IFLA_STATS64
            | libc::IFLA_CARRIER_CHANGES
            | libc::IFLA_PERM_ADDRESS,
        )
        | (
            libc::RTM_NEWROUTE,
            libc::RTA_DST
            | libc::RTA_SRC
            | libc::RTA_OIF
            | libc::RTA_GATEWAY
            | libc::RTA_PRIORITY
            | libc::RTA_PREFSRC
            | libc::RTA_CACHEINFO
            | libc::RTA_TABLE
            | libc::RTA_VIA
            | libc::RTA_PREF,
        )
        | (libc::RTM_NEWNEIGH, libc::NDA_DST | libc::NDA_LLADDR)
        | (libc::RTM_NEWADDR | libc::RTM_NEWRULE, _) => Need::All,
        _ => Need::Nothing,
    }
}

/// The attributes of a message that are needed, each with its padding. Inner attributes are repeated with the
/// outer one around each of them, so that they do not depend on each other.
fn needed_attributes(message_type: u16, attributes: &[u8]) -> Vec<Vec<u8>> {
    let mut needed = Vec::new();
    for (kind, value) in split(attributes) {
        match need(message_type, kind) {
            Need::Nothing => {}
            Need::All => needed.extend(join(kind, value)),
            Need::NextHops => needed.extend(join(kind, &needed_next_hops(value))),
            Need::Inner(wanted) => {
                let inner = split(value).filter(|(kind, _)| *kind == wanted);
                let inner = inner.filter_map(|(kind, value)| join(kind, value));
                needed.extend(inner.filter_map(|inner| join(kind, &inner)));
            }
        }
    }
    needed
}

/// The next hops of a route, with only the attributes that say which router to use.
fn needed_next_hops(mut next_hops: &[u8]) -> Vec<u8> {
    let mut needed = Vec::new();
    // Each starts with its length, flags, weight and adapter.
    while let Some((length, _)) = next_hops.split_first_chunk() {
        let length = usize::from(u16::from_ne_bytes(*length));
        let Some((next_hop, others)) = next_hops.split_at_checked(length) else {
            break;
        };
        let Some((fixed, attributes)) = next_hop.split_first_chunk::<8>() else {
            break;
        };
        let router: Vec<_> = split(attributes)
            .filter(|(kind, _)| matches!(*kind, libc::RTA_GATEWAY | libc::RTA_VIA))
            .filter_map(|(kind, value)| join(kind, value))
            .flatten()
            .collect();
        let length = u16::try_from(fixed.len() + router.len()).unwrap_or(u16::MAX);
        needed.extend(length.to_ne_bytes());
        needed.extend(&fixed[2..]);
        needed.extend(router);
        next_hops = others;
    }
    needed
}

/// The kinds and the values of attributes, up to one that does not fit.
fn split(attributes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    NlasIterator::new(attributes).map_while(|attribute| {
        let attribute = attribute.ok()?;
        let kind = attribute.kind();
        // The attribute's buffer goes on to the end of the message.
        let length = usize::from(attribute.length());
        Some((kind, attribute.into_inner().get(NLA_HEADER_SIZE..length)?))
    })
}

/// An attribute with its padding. `None` if it is too long.
fn join(kind: u16, value: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(NLA_HEADER_SIZE + value.len()).ok()?;
    let mut attribute = [&length.to_ne_bytes()[..], &kind.to_ne_bytes(), value].concat();
    attribute.resize(attribute.len().next_multiple_of(NLA_ALIGNTO), 0);
    Some(attribute)
}

/// A socket for requests.
///
/// The kernel sends only one list at a time on a socket and refuses requests for others in the meantime. It
/// also drops answers that do not fit the socket's buffer, for example beside a list. So, requests wait for
/// each other here. Each is a task, so that the others do not have to wait until somebody asks for its result.
#[derive(Debug, Clone)]
pub(super) struct Requester {
    handle: ConnectionHandle<Message>,
    turn: Arc<Mutex<()>>,
}

/// How the kernel took a request.
#[derive(Debug)]
enum Outcome {
    Messages(Vec<RouteNetlinkMessage>),
    Refused(io::Error),
    /// The list changed while it was sent, so that entries can be missing or be there twice.
    Interrupted,
}

impl Requester {
    /// Opens the socket. A task takes care of it until the last clone is dropped.
    pub fn open() -> Result<Self> {
        let what = "open a netlink socket";
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|error| Error::kernel(what, error))?;
        let (mut connection, handle, _) =
            new_connection::<Message>(NETLINK_ROUTE).map_err(|error| Error::io(what, error))?;
        // The last message of a list says whether the list is complete.
        connection.set_forward_done(true);
        runtime.spawn(connection);
        Ok(Self {
            handle,
            turn: Arc::new(Mutex::new(())),
        })
    }

    /// Requests a list. `what` completes the sentence "the kernel failed to ...".
    pub async fn list(
        &self,
        what: &str,
        request: RouteNetlinkMessage,
    ) -> Result<Vec<RouteNetlinkMessage>> {
        let (requester, text) = (self.clone(), what.to_owned());
        self.in_turn(
            what,
            async move { requester.list_now(&text, request).await },
        )
        .await
    }

    /// Requests a single thing. The inner error is the kernel's answer.
    pub async fn get(
        &self,
        what: &str,
        request: RouteNetlinkMessage,
    ) -> Result<io::Result<RouteNetlinkMessage>> {
        let (requester, text) = (self.clone(), what.to_owned());
        self.in_turn(what, async move { requester.get_now(&text, request).await })
            .await
    }

    /// Makes a request after the ones before. It goes on if nobody waits for it any more.
    async fn in_turn<T: Send + 'static>(
        &self,
        what: &str,
        request: impl Future<Output = Result<T>> + Send + 'static,
    ) -> Result<T> {
        let turn = Arc::clone(&self.turn);
        let task = tokio::spawn(async move {
            let _turn = turn.lock().await;
            request.await
        });
        task.await.map_err(|error| Error::kernel(what, error))?
    }

    async fn list_now(
        &self,
        what: &str,
        request: RouteNetlinkMessage,
    ) -> Result<Vec<RouteNetlinkMessage>> {
        for attempt in 1..=DUMP_ATTEMPTS {
            match self.exchange(what, request.clone(), NLM_F_DUMP).await? {
                Outcome::Messages(messages) => return Ok(messages),
                Outcome::Interrupted => {}
                // The kernel still sends a list that took too long before.
                Outcome::Refused(error) if error.raw_os_error() == Some(libc::EBUSY) => {}
                Outcome::Refused(error) => return Err(Error::kernel(what, error)),
            }
            sleep(DUMP_PAUSE * attempt).await;
        }
        Err(Error::kernel(what, "the list does not stop changing"))
    }

    async fn get_now(
        &self,
        what: &str,
        request: RouteNetlinkMessage,
    ) -> Result<io::Result<RouteNetlinkMessage>> {
        match self.exchange(what, request, 0).await? {
            Outcome::Refused(error) => Ok(Err(error)),
            Outcome::Messages(messages) => match messages.into_iter().next() {
                Some(message) => Ok(Ok(message)),
                None => Err(Error::kernel(what, "the answer is empty")),
            },
            Outcome::Interrupted => Err(Error::kernel(what, "the answer is incomplete")),
        }
    }

    /// Sends a request, and waits for the last message of the answer.
    async fn exchange(
        &self,
        what: &str,
        request: RouteNetlinkMessage,
        flags: u16,
    ) -> Result<Outcome> {
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        let request = Message::new(Body::Known(request));
        let replies = self
            .handle
            .request(
                NetlinkMessage::new(header, NetlinkPayload::InnerMessage(request)),
                SocketAddr::new(0, 0),
            )
            .map_err(|error| Error::kernel(what, error))?;
        outcome(what, replies).await
    }
}

/// Reads the answer to a request, up to its last message.
async fn outcome(
    what: &str,
    mut replies: impl Stream<Item = NetlinkMessage<Message>> + Unpin,
) -> Result<Outcome> {
    let mut messages = Vec::new();
    let mut interrupted = false;
    loop {
        let reply = timeout(REPLY_TIMEOUT, replies.next())
            .await
            .map_err(|_| Error::kernel(what, "it did not answer"))?
            .ok_or_else(|| Error::kernel(what, "the netlink socket was closed"))?;
        interrupted |= reply.header.flags & NLM_F_DUMP_INTR != 0;
        match reply.payload {
            NetlinkPayload::InnerMessage(message) => {
                messages.push(known(message)?);
                if reply.header.flags & NLM_F_MULTIPART != 0 {
                    continue;
                }
            }
            NetlinkPayload::Done(done) if done.code < 0 => {
                return Ok(Outcome::Refused(errno(done.code)));
            }
            NetlinkPayload::Error(error) if error.code.is_some() => {
                return Ok(Outcome::Refused(errno(error.raw_code())));
            }
            NetlinkPayload::Done(_) => {}
            _ => continue,
        }
        return Ok(if interrupted {
            Outcome::Interrupted
        } else {
            Outcome::Messages(messages)
        });
    }
}

/// The content of a message. Fails if there is nothing that can be read, as it is unknown what is missing.
fn known(message: Message) -> Result<RouteNetlinkMessage> {
    match message.body {
        Body::Known(message) => Ok(message),
        Body::Unknown { message_type } => Err(Error::unexpected(
            format!("the kernel's message of type {message_type}"),
            "it has no fixed part",
        )),
    }
}

/// The error for a negative error number.
fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code.saturating_neg())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use futures_util::stream;
    use netlink_packet_core::{DoneMessage, ErrorMessage};
    use rtnetlink::packet_route::link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage, Prop};
    use rtnetlink::packet_route::route::RouteAttribute;
    use std::net::Ipv4Addr;
    use std::num::NonZeroI32;

    /// An attribute, with its padding.
    pub fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        join(kind, value).unwrap()
    }

    /// Reads a message from its fixed part and its attributes.
    pub fn read(message_type: u16, parts: &[&[u8]]) -> Body {
        let mut header = NetlinkHeader::default();
        header.message_type = message_type;
        let Ok(message) = Message::deserialize(&header, &parts.concat());
        message.body
    }

    fn link(attributes: &[Vec<u8>]) -> LinkMessage {
        let mut fixed = [0; 16];
        fixed[4..8].copy_from_slice(&7_u32.to_ne_bytes());
        let body = read(libc::RTM_NEWLINK, &[&fixed, &attributes.concat()]);
        let Body::Known(RouteNetlinkMessage::NewLink(message)) = body else {
            panic!("{body:?}");
        };
        assert_eq!(message.header.index, 7);
        message
    }

    #[test]
    fn unreadable_attributes_do_not_hide_the_others() {
        let message = link(&[
            attribute(libc::IFLA_MTU, &[1, 2, 3]),
            attribute(libc::IFLA_IFNAME, b"lan0\0"),
            attribute(libc::IFLA_LINKINFO, &[9]),
            attribute(libc::IFLA_OPERSTATE, &[6, 0]),
            attribute(libc::IFLA_CARRIER_CHANGES, &1000_u32.to_ne_bytes()),
            attribute(0x3fff, b"new"),
        ]);
        assert_eq!(
            message.attributes,
            [
                LinkAttribute::IfName("lan0".into()),
                LinkAttribute::CarrierChanges(1000),
            ]
        );
    }

    #[test]
    fn unreadable_inner_attributes_do_not_hide_the_others() {
        let names = [
            attribute(libc::IFLA_ALT_IFNAME, b"one\0"),
            attribute(libc::IFLA_ALT_IFNAME, &[0xff, 0xff, 0]),
            attribute(99, b"new"),
            attribute(libc::IFLA_ALT_IFNAME, b"two\0"),
        ];
        // The parser panics on settings like these.
        let settings = attribute(2, &attribute(3, &[0; 8]));
        let kind = attribute(libc::IFLA_INFO_KIND, b"bareudp\0");
        let message = link(&[
            attribute(libc::IFLA_PROP_LIST, &names.concat()),
            attribute(libc::IFLA_LINKINFO, &[kind, settings].concat()),
        ]);
        let name = |name: &str| LinkAttribute::PropList(vec![Prop::AltIfName(name.into())]);
        assert_eq!(
            message.attributes,
            [
                name("one"),
                name("two"),
                LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::BareUdp)]),
            ]
        );
    }

    fn route(attributes: &[Vec<u8>]) -> Vec<RouteAttribute> {
        let mut fixed = [0; 12];
        fixed[0] = u8::try_from(libc::AF_INET).unwrap();
        let body = read(libc::RTM_NEWROUTE, &[&fixed, &attributes.concat()]);
        let Body::Known(RouteNetlinkMessage::NewRoute(message)) = body else {
            panic!("{body:?}");
        };
        message.attributes
    }

    #[test]
    fn unreadable_tunnels_do_not_hide_routes() {
        // One of them is for MPLS, which has other contents.
        let tunnel = [
            attribute(libc::RTA_ENCAP, &attribute(1, &[1])),
            attribute(libc::RTA_ENCAP_TYPE, &1_u16.to_ne_bytes()),
        ];
        let router = Ipv4Addr::new(192, 0, 2, 1);
        let gateway = attribute(libc::RTA_GATEWAY, &router.octets());
        let expected = RouteAttribute::Gateway(router.into());
        let plain = route(&[&tunnel[..], std::slice::from_ref(&gateway)].concat());
        assert_eq!(plain, std::slice::from_ref(&expected));

        let next_hop = [tunnel.concat(), gateway].concat();
        let length = u16::try_from(8 + next_hop.len()).unwrap();
        let mut next_hops = [&length.to_ne_bytes()[..], &[0, 4, 7, 0, 0, 0], &next_hop].concat();
        // The second one is cut off.
        next_hops.extend([64, 0, 0, 0, 8, 0, 0, 0]);
        let several = route(&[attribute(libc::RTA_MULTIPATH, &next_hops)]);
        let [RouteAttribute::MultiPath(next_hops)] = &several[..] else {
            panic!("{several:?}");
        };
        let [next_hop] = &next_hops[..] else {
            panic!("{next_hops:?}");
        };
        assert_eq!(next_hop.hops, 4);
        assert_eq!(next_hop.attributes, [expected]);
    }

    /// Pseudo-random bytes. Most of them are small, to often be lengths and numbers that mean something.
    fn noise(seed: &mut u64, length: usize) -> Vec<u8> {
        let mut byte = || {
            *seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let [byte, large, ..] = seed.to_be_bytes();
            if large < 64 { byte } else { byte % 24 }
        };
        (0..length).map(|_| byte()).collect()
    }

    #[test]
    fn noise_is_read_without_panics() {
        let mut seed = 1;
        for round in 0..5000_usize {
            // What is new and what was deleted.
            for message_type in (16..36).filter(|number| number % 4 < 2) {
                let length = fixed_length(message_type).unwrap();
                let mut payload = noise(&mut seed, length);
                let families = [libc::AF_INET, libc::AF_INET6, libc::AF_UNSPEC];
                payload[0] = u8::try_from(families[round % 3]).unwrap();
                let kind = u16::try_from(round % 60).unwrap();
                payload.extend(attribute(kind, &noise(&mut seed, round % 37)));
                payload.extend(attribute(kind + 1, &noise(&mut seed, 4 << (round % 3))));
                payload.extend(noise(&mut seed, round % 13));
                let body = read(message_type, &[&payload]);
                assert!(matches!(body, Body::Known(_)), "{payload:?}");
            }
        }
    }

    #[test]
    fn a_broken_end_does_not_hide_the_start() {
        let body = read(
            libc::RTM_NEWLINK,
            &[
                &[0; 16],
                &attribute(libc::IFLA_IFNAME, b"lan0\0"),
                &[200, 0, 4, 0],
            ],
        );
        let Body::Known(RouteNetlinkMessage::NewLink(message)) = body else {
            panic!("{body:?}");
        };
        assert_eq!(message.attributes.len(), 1);
    }

    #[test]
    fn messages_without_a_fixed_part_are_not_dropped() {
        for (message_type, payload) in [(libc::RTM_NEWLINK, &[0; 15][..]), (9999, &[0; 64])] {
            assert_eq!(
                read(message_type, &[payload]),
                Body::Unknown { message_type }
            );
        }
    }

    /// What becomes of the replies to a request.
    async fn outcome_of(replies: &[(u16, NetlinkPayload<Message>)]) -> Result<Outcome> {
        let replies = replies.iter().map(|(flags, payload)| {
            let mut header = NetlinkHeader::default();
            header.flags = *flags;
            NetlinkMessage::new(header, payload.clone())
        });
        outcome("test", stream::iter(replies)).await
    }

    fn reply() -> NetlinkPayload<Message> {
        let body = read(libc::RTM_NEWLINK, &[&[0; 16]]);
        NetlinkPayload::InnerMessage(Message::new(body))
    }

    fn done(code: i32) -> NetlinkPayload<Message> {
        let mut done = DoneMessage::default();
        done.code = code;
        NetlinkPayload::Done(done)
    }

    #[tokio::test]
    async fn answers_have_an_end() {
        let list = [(NLM_F_MULTIPART, reply()), (NLM_F_MULTIPART, reply())];
        let complete = [&list[..], &[(NLM_F_MULTIPART, done(0))]].concat();
        let complete = outcome_of(&complete).await.unwrap();
        assert!(matches!(complete, Outcome::Messages(messages) if messages.len() == 2));
        assert!(outcome_of(&list).await.is_err());
        let single = outcome_of(&[(0, reply()), (0, reply())]).await.unwrap();
        assert!(matches!(single, Outcome::Messages(messages) if messages.len() == 1));
    }

    #[tokio::test]
    async fn lists_that_changed_are_not_taken() {
        let interrupted = NLM_F_MULTIPART | NLM_F_DUMP_INTR;
        let good = (NLM_F_MULTIPART, reply());
        for replies in [
            [
                (interrupted, reply()),
                good.clone(),
                (NLM_F_MULTIPART, done(0)),
            ],
            [good.clone(), good, (interrupted, done(0))],
        ] {
            let outcome = outcome_of(&replies).await.unwrap();
            assert!(matches!(outcome, Outcome::Interrupted));
        }
    }

    #[tokio::test]
    async fn refusals_have_reasons() {
        let mut error = ErrorMessage::default();
        error.code = NonZeroI32::new(-libc::ENETUNREACH);
        for (payload, expected) in [
            (done(-libc::EMSGSIZE), libc::EMSGSIZE),
            (NetlinkPayload::Error(error), libc::ENETUNREACH),
        ] {
            let outcome = outcome_of(&[(0, payload)]).await.unwrap();
            let Outcome::Refused(error) = outcome else {
                panic!("{outcome:?}");
            };
            assert_eq!(error.raw_os_error(), Some(expected));
        }
    }

    #[test]
    fn opening_needs_a_runtime() {
        assert!(matches!(Requester::open(), Err(Error::Kernel { .. })));
    }
}
