//! Sockets for ICMP echo requests, and their packets.
//!
//! * Linux has datagram sockets for this. The kernel chooses their identifier, computes the checksums, and
//!   gives each socket only the replies to its own identifier.
//! * The kernel keeps ICMP errors in the socket's error queue, with the start of the packet that caused
//!   them. On top of that, it lets the next call on the socket fail with the same error, whatever that call
//!   does. These failures are no news, so such calls are repeated.
//! * The kernel notes when packets arrive. It does so by the wall clock, which is only used for the time
//!   since then.

use std::collections::VecDeque;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::errno::Errno;
use nix::net::if_::if_nametoindex;
use nix::sys::socket::sockopt::{
    BindToDevice, Ipv4RecvErr, Ipv4RecvTtl, Ipv6RecvErr, Ipv6RecvHopLimit, ReceiveTimestampns,
};
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SetSockOpt, SockaddrLike, SockaddrStorage, recvmsg, setsockopt,
};
use nix::sys::time::TimeSpec;
use nix::{setsockopt_impl, sockopt_impl};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::task::yield_now;

use super::{LONGEST, ProbeError};
use crate::error::{Error, Result};

/// What tells this run's packets from those of other programs.
type Token = [u8; 8];

/// What a socket received about one of its probes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Incoming {
    /// The probe.
    pub(crate) sequence: u16,
    /// Who sent it.
    pub(crate) from: Option<IpAddr>,
    /// When it arrived.
    pub(crate) at: Instant,
    /// What it says.
    pub(crate) answer: Answer,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Answer {
    /// The device replied.
    Reply {
        /// How many hops the reply could still have taken.
        ttl: Option<u8>,
    },
    /// A device on the way, or the destination, sent an error.
    Error(ProbeError),
}

/// Why a probe was not sent.
#[derive(Debug)]
pub(crate) struct SendFailure {
    /// The kernel's reason.
    pub(crate) error: io::Error,
    /// The adapter's MTU, if that is the reason.
    mtu_bytes: Option<u32>,
}

impl From<SendFailure> for ProbeError {
    fn from(failure: SendFailure) -> Self {
        let Some(errno) = failure.error.raw_os_error().map(Errno::from_raw) else {
            return Self::NotSent {
                why: failure.error.to_string(),
            };
        };
        if errno == Errno::EMSGSIZE {
            return Self::PacketTooBig {
                mtu_bytes: failure.mtu_bytes,
            };
        }
        Self::NotSent {
            why: errno.desc().to_owned(),
        }
    }
}

// Not in the nix crate.
sockopt_impl!(
    /// Whether IPv4 packets can be split.
    MtuDiscover,
    SetOnly,
    libc::IPPROTO_IP,
    libc::IP_MTU_DISCOVER,
    libc::c_int
);
sockopt_impl!(
    /// Whether IPv6 packets can be split.
    MtuDiscoverV6,
    SetOnly,
    libc::IPPROTO_IPV6,
    libc::IPV6_MTU_DISCOVER,
    libc::c_int
);

/// How often a call is repeated that fails because of earlier packets. Each error makes one call fail.
const ATTEMPTS: usize = 16;

/// How many messages are read from a queue before other tasks get their turn.
const MOST_AT_ONCE: usize = 128;

/// A socket that sends echo requests to one address.
#[derive(Debug)]
pub(crate) struct EchoSocket {
    /// Not really a UDP socket. But tokio does not care, as long as none of its own sending and receiving is
    /// used.
    socket: UdpSocket,
    destination: SockAddr,
    reader: Reader,
    /// What was read when it was not asked for.
    queued: VecDeque<Incoming>,
    same_checksum: bool,
}

impl EchoSocket {
    /// Opens a socket for probes with `size` bytes of data.
    pub(crate) fn open(address: IpAddr, interface: Option<&str>, size: usize) -> Result<Self> {
        let (domain, protocol) = match address {
            IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
            IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(protocol)).map_err(not_opened)?;
        if let Some(interface) = interface {
            use_interface(&socket, interface)?;
        }
        let destination = destination(address, interface)?;
        match address {
            IpAddr::V4(_) => {
                set(&socket, Ipv4RecvErr, &true)?;
                set(&socket, Ipv4RecvTtl, &true)?;
            }
            IpAddr::V6(_) => {
                set(&socket, Ipv6RecvErr, &true)?;
                set(&socket, Ipv6RecvHopLimit, &true)?;
            }
        }
        set(&socket, ReceiveTimestampns, &true)?;
        socket
            .set_nonblocking(true)
            .and_then(|()| UdpSocket::from_std(socket.into()))
            .map(|socket| Self {
                socket,
                destination: destination.into(),
                reader: Reader::new(address, size),
                queued: VecDeque::new(),
                same_checksum: false,
            })
            .map_err(not_set_up)
    }

    /// Sets how many hops the next probes can take. The kernel has a separate setting for multicast.
    pub(crate) fn set_ttl(&self, ttl: u8) -> Result<()> {
        let socket = SockRef::from(&self.socket);
        let ttl = u32::from(ttl);
        let result = if self.destination.is_ipv4() {
            socket
                .set_ttl_v4(ttl)
                .and_then(|()| socket.set_multicast_ttl_v4(ttl))
        } else {
            socket
                .set_unicast_hops_v6(ttl)
                .and_then(|()| socket.set_multicast_hops_v6(ttl))
        };
        result.map_err(not_set_up)
    }

    /// Keeps routers from splitting probes, and this computer from caring about the path's MTU that it
    /// learned before.
    pub(super) fn forbid_fragments(&self) -> Result<()> {
        if self.destination.is_ipv4() {
            set(&self.socket, MtuDiscover, &libc::IP_PMTUDISC_PROBE)
        } else {
            set(&self.socket, MtuDiscoverV6, &libc::IPV6_PMTUDISC_PROBE)
        }
    }

    /// Gives all probes the same checksum. Some routers choose one of several paths by it.
    pub(crate) const fn keep_checksum(&mut self) {
        self.same_checksum = true;
    }

    /// Sends a probe. Also returns when that was.
    pub(crate) fn send(
        &mut self,
        sequence: u16,
    ) -> (Instant, std::result::Result<(), SendFailure>) {
        let packet = self.reader.request(sequence, self.same_checksum);
        let mut attempts = 0;
        loop {
            attempts += 1;
            let sent = Instant::now();
            let Err(error) = SockRef::from(&self.socket).send_to(&packet, &self.destination) else {
                return (sent, Ok(()));
            };
            let drained = self.drain_errors();
            // Errors are not always queued, so the first failure can always be about an earlier packet.
            let earlier = attempts == 1 || drained.earlier;
            if !earlier || attempts >= ATTEMPTS {
                let mtu_bytes = drained.local_mtu;
                return (sent, Err(SendFailure { error, mtu_bytes }));
            }
        }
    }

    /// Reads the errors that came until now, and keeps those that are about probes.
    fn drain_errors(&mut self) -> Drained {
        let mut drained = Drained::default();
        for _ in 0..MOST_AT_ONCE {
            let Ok(Some((_, message))) = self.reader.read_error(&self.socket) else {
                break;
            };
            drained.earlier |= !matches!(message, Message::LocalMtu(_));
            match message {
                Message::Ours(incoming) => self.queued.push_back(incoming),
                Message::LocalMtu(bytes) => drained.local_mtu = Some(bytes),
                Message::Unknown => {}
            }
        }
        drained
    }

    /// Waits until there may be something to receive.
    pub(crate) async fn ready(&self) -> Result<()> {
        if !self.queued.is_empty() {
            return Ok(());
        }
        self.socket
            .ready(Interest::READABLE.add(Interest::ERROR))
            .await
            .map(drop)
            .map_err(|error| Error::io("wait for replies", error))
    }

    /// Hands over what arrived. Returns until when all replies were read, so that older probes without one
    /// have none.
    ///
    /// Nothing waits here for something to arrive. But if it arrives faster than it can be read, other tasks
    /// get their turn, and the rest has to wait for the next call.
    pub(crate) async fn receive(&mut self, mut take: impl FnMut(Incoming)) -> Result<Instant> {
        let mut until = Instant::now();
        self.queued.drain(..).for_each(&mut take);
        let more_errors = self.read_some(Queue::Errors, &mut take)?;
        let more_replies = self.read_some(Queue::Replies, &mut take)?;
        if let Some(last) = more_replies {
            until = until.min(last);
        }
        if more_errors.or(more_replies).is_some() {
            yield_now().await;
        }
        Ok(until)
    }

    /// Reads a queue. If there may be more in it, returns when the last message arrived that was read.
    fn read_some(
        &mut self,
        queue: Queue,
        take: &mut impl FnMut(Incoming),
    ) -> Result<Option<Instant>> {
        let mut last = None;
        for _ in 0..MOST_AT_ONCE {
            let next = self
                .next(queue)
                .map_err(|error| Error::io("receive replies", error))?;
            let Some((at, message)) = next else {
                return Ok(None);
            };
            last = Some(at);
            if let Message::Ours(incoming) = message {
                take(incoming);
            }
        }
        Ok(last)
    }

    /// Takes the next message from a queue. This also finds what tokio does not know of yet.
    fn next(&mut self, queue: Queue) -> io::Result<Option<(Instant, Message)>> {
        let Self { socket, reader, .. } = self;
        if let Some(message) = reader.read(queue, socket)? {
            return Ok(Some(message));
        }
        // Finding nothing in `try_io` makes tokio wait for something new, but not miss what came since then.
        // It does nothing at all for several interests at once.
        let result = socket.try_io(queue.interest(), || {
            let message = reader.read(queue, socket)?;
            message.ok_or_else(|| io::ErrorKind::WouldBlock.into())
        });
        match result {
            Ok(message) => Ok(Some(message)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// What was in the error queue after a packet was not sent.
#[derive(Debug, Default)]
struct Drained {
    /// There were errors of earlier packets.
    earlier: bool,
    /// The kernel refused a packet that is larger than this.
    local_mtu: Option<u32>,
}

fn not_opened(error: io::Error) -> Error {
    let what = if error.kind() == io::ErrorKind::PermissionDenied {
        "ping: net.ipv4.ping_group_range has to include a group of this user"
    } else {
        "open an ICMP socket"
    };
    Error::io(what, error)
}

fn not_set_up(error: io::Error) -> Error {
    Error::io("set up an ICMP socket", error)
}

fn set<O: SetSockOpt>(socket: &impl AsFd, option: O, value: &O::Val) -> Result<()> {
    setsockopt(socket, option, value).map_err(|errno| not_set_up(errno.into()))
}

/// Binds a socket to a network adapter. Since Linux 5.7, this needs no privileges, as long as it was not
/// bound before.
fn use_interface(socket: &Socket, interface: &str) -> Result<()> {
    // The kernel cuts longer names, and takes an empty one as none.
    if interface.is_empty() || interface.len() >= libc::IFNAMSIZ || interface.contains('\0') {
        return Err(Error::NoSuchAdapter(interface.to_owned()));
    }
    setsockopt(socket, BindToDevice, &interface.into()).map_err(|errno| match errno {
        Errno::ENODEV => Error::NoSuchAdapter(interface.to_owned()),
        _ => Error::io(format!("use the network adapter {interface}"), errno.into()),
    })
}

fn destination(address: IpAddr, interface: Option<&str>) -> Result<SocketAddr> {
    let invalid = |why: &str| {
        Err(Error::InvalidValue {
            name: "the address".to_owned(),
            value: address.to_string(),
            why: why.to_owned(),
        })
    };
    // The kernel would send these to this computer, or to the gateway.
    if address.is_unspecified() {
        return invalid("no device has it");
    }
    let address = match address {
        IpAddr::V4(_) => return Ok(SocketAddr::new(address, 0)),
        IpAddr::V6(address) => address,
    };
    let scope = match interface {
        Some(interface) => {
            if_nametoindex(interface).map_err(|_| Error::NoSuchAdapter(interface.to_owned()))?
        }
        None if is_link_local(address) => {
            return invalid("link-local addresses need a network adapter");
        }
        None => 0,
    };
    Ok(SocketAddrV6::new(address, 0, 0, scope).into())
}

/// Whether an address can mean other devices on each adapter.
const fn is_link_local(address: Ipv6Addr) -> bool {
    // Multicast within a device, and within a link.
    let multicast = matches!(address.segments()[0] & 0xff0f, 0xff01 | 0xff02);
    address.is_unicast_link_local() || multicast
}

/// What the kernel tells along with a packet.
#[derive(Debug, Default, PartialEq)]
struct Ancillary {
    arrival: Option<SystemTime>,
    ttl: Option<u8>,
    error: Option<QueuedError>,
}

/// An error from a socket's error queue.
#[derive(Debug, Clone, PartialEq)]
struct QueuedError {
    origin: u8,
    errno: u32,
    icmp_type: u8,
    icmp_code: u8,
    info: u32,
    from: Option<IpAddr>,
}

impl QueuedError {
    const fn new(error: &libc::sock_extended_err, from: Option<IpAddr>) -> Self {
        Self {
            origin: error.ee_origin,
            errno: error.ee_errno,
            icmp_type: error.ee_type,
            icmp_code: error.ee_code,
            info: error.ee_info,
            from,
        }
    }

    /// What the error means. `quoted` is the start of the packet that caused it, without its IP header.
    fn read(&self, quoted: &[u8], at: Instant) -> Message {
        let (request, what) = match self.origin {
            libc::SO_EE_ORIGIN_ICMP => (
                ECHO_REQUEST,
                v4_error(self.icmp_type, self.icmp_code, self.info),
            ),
            libc::SO_EE_ORIGIN_ICMP6 => (
                ECHO_REQUEST_V6,
                v6_error(self.icmp_type, self.icmp_code, self.info),
            ),
            libc::SO_EE_ORIGIN_LOCAL if self.errno == libc::EMSGSIZE as u32 => {
                return Message::LocalMtu(self.info);
            }
            _ => return Message::Unknown,
        };
        match Echo::parse(quoted) {
            Some(echo) if echo.kind == request => Message::Ours(Incoming {
                sequence: echo.sequence,
                from: self.from,
                at,
                answer: Answer::Error(what),
            }),
            _ => Message::Unknown,
        }
    }
}

impl Ancillary {
    fn new(messages: impl IntoIterator<Item = ControlMessageOwned>) -> Self {
        let mut ancillary = Self::default();
        for message in messages {
            match message {
                ControlMessageOwned::ScmTimestampns(time) => {
                    ancillary.arrival = system_time(time);
                }
                ControlMessageOwned::Ipv4Ttl(ttl) | ControlMessageOwned::Ipv6HopLimit(ttl) => {
                    ancillary.ttl = u8::try_from(ttl).ok();
                }
                ControlMessageOwned::Ipv4RecvErr(error, from) => {
                    let from = from
                        .filter(|from| i32::from(from.sin_family) == libc::AF_INET)
                        .map(|from| Ipv4Addr::from_bits(u32::from_be(from.sin_addr.s_addr)));
                    ancillary.error = Some(QueuedError::new(&error, from.map(IpAddr::V4)));
                }
                ControlMessageOwned::Ipv6RecvErr(error, from) => {
                    let from = from
                        .filter(|from| i32::from(from.sin6_family) == libc::AF_INET6)
                        .map(|from| Ipv6Addr::from(from.sin6_addr.s6_addr).to_canonical());
                    ancillary.error = Some(QueuedError::new(&error, from));
                }
                _ => {}
            }
        }
        ancillary
    }

    /// When the packet arrived, by the monotonic clock.
    fn arrival(&self, wall: SystemTime, now: Instant) -> Instant {
        self.arrival
            .and_then(|arrival| wall.duration_since(arrival).ok())
            // Nobody waits that long, so the clock must have been set.
            .filter(|delay| *delay <= LONGEST)
            .and_then(|delay| now.checked_sub(delay))
            .unwrap_or(now)
    }
}

fn system_time(time: TimeSpec) -> Option<SystemTime> {
    let seconds = Duration::from_secs(u64::try_from(time.tv_sec()).ok()?);
    let rest = Duration::from_nanos(u64::try_from(time.tv_nsec()).ok()?);
    UNIX_EPOCH.checked_add(seconds)?.checked_add(rest)
}

/// Reads an ICMP error. `info` is the kernel's.
const fn v4_error(icmp_type: u8, icmp_code: u8, info: u32) -> ProbeError {
    match (icmp_type, icmp_code) {
        (3, 0 | 6 | 11) => ProbeError::NetworkUnreachable,
        (3, 1 | 7 | 12) => ProbeError::HostUnreachable,
        (3, 2) => ProbeError::ProtocolUnreachable,
        (3, 3) => ProbeError::PortUnreachable,
        (3, 4) => too_big(info),
        (3, 9 | 10 | 13) => ProbeError::Prohibited,
        (5, _) => ProbeError::Redirect {
            gateway: if info == 0 {
                None
            } else {
                Some(IpAddr::V4(Ipv4Addr::from_bits(info)))
            },
        },
        (11, 0) => ProbeError::TtlExceeded,
        _ => ProbeError::Other {
            icmp_type,
            icmp_code,
        },
    }
}

/// Reads an ICMPv6 error. `info` is the kernel's. The kernel keeps redirects to itself.
const fn v6_error(icmp_type: u8, icmp_code: u8, info: u32) -> ProbeError {
    match (icmp_type, icmp_code) {
        (1, 0) => ProbeError::NetworkUnreachable,
        (1, 1 | 5 | 6) => ProbeError::Prohibited,
        (1, 3) => ProbeError::HostUnreachable,
        (1, 4) => ProbeError::PortUnreachable,
        (2, _) => too_big(info),
        (3, 0) => ProbeError::TtlExceeded,
        _ => ProbeError::Other {
            icmp_type,
            icmp_code,
        },
    }
}

/// Old routers do not tell the MTU.
const fn too_big(mtu: u32) -> ProbeError {
    ProbeError::PacketTooBig {
        mtu_bytes: if mtu == 0 { None } else { Some(mtu) },
    }
}

/// A socket has two queues.
#[derive(Debug, Clone, Copy)]
enum Queue {
    Errors,
    Replies,
}

impl Queue {
    /// Errors do not make a socket readable.
    const fn interest(self) -> Interest {
        match self {
            Self::Errors => Interest::ERROR,
            Self::Replies => Interest::READABLE,
        }
    }
}

/// What was in one of a socket's queues.
#[derive(Debug, PartialEq)]
enum Message {
    /// Something about a probe of this socket.
    Ours(Incoming),
    /// This computer refused to send a packet that is larger than this.
    LocalMtu(u32),
    /// Something that can be ignored.
    Unknown,
}

const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;

/// An echo request or reply.
#[derive(Debug, PartialEq)]
struct Echo<'a> {
    kind: u8,
    sequence: u16,
    data: &'a [u8],
}

impl<'a> Echo<'a> {
    /// The kernel checked the checksum and the identifier.
    fn parse(packet: &'a [u8]) -> Option<Self> {
        let ([kind, code, _, _, _, _, high, low], data) = packet.split_first_chunk()?;
        (*code == 0).then_some(Self {
            kind: *kind,
            sequence: u16::from_be_bytes([*high, *low]),
            data,
        })
    }
}

/// The kernel writes structures with numbers of 8 bytes into it.
#[repr(align(8))]
struct ControlBuffer([u8; 256]);

/// Writes and reads the packets of one socket.
#[derive(Debug)]
struct Reader {
    token: Token,
    size: usize,
    request: u8,
    reply: u8,
    buffer: Vec<u8>,
}

impl Reader {
    fn new(address: IpAddr, size: usize) -> Self {
        let (request, reply) = match address {
            IpAddr::V4(_) => (ECHO_REQUEST, ECHO_REPLY),
            IpAddr::V6(_) => (ECHO_REQUEST_V6, ECHO_REPLY_V6),
        };
        Self {
            token: RandomState::new().hash_one(0).to_ne_bytes(),
            size,
            request,
            reply,
            buffer: vec![0; size.saturating_add(128)],
        }
    }

    /// A probe. The kernel fills in the identifier and the checksum.
    fn request(&self, sequence: u16, same_checksum: bool) -> Vec<u8> {
        let mut packet = vec![self.request, 0, 0, 0, 0, 0];
        packet.extend(sequence.to_be_bytes());
        // Cancels out the sequence number in the checksum.
        let balance = same_checksum.then(|| (!sequence).to_be_bytes());
        let data = self.token.into_iter().chain(balance.into_iter().flatten());
        packet.extend(data.chain((0..=u8::MAX).cycle()).take(self.size));
        packet
    }

    /// Some devices cut the data that they send back, so only its start has to be right.
    fn is_ours(&self, echo: &Echo<'_>) -> bool {
        let known = self.token.iter().take(self.size);
        echo.kind == self.reply
            && echo.data.len() >= known.len()
            && known.zip(echo.data).all(|(ours, theirs)| ours == theirs)
    }

    /// Takes the next message from a queue, with the time when it arrived. Does not wait.
    fn read(&mut self, queue: Queue, socket: &UdpSocket) -> io::Result<Option<(Instant, Message)>> {
        match queue {
            Queue::Errors => self.read_error(socket),
            Queue::Replies => self.read_reply(socket),
        }
    }

    /// Takes the next message from the error queue.
    fn read_error(&mut self, socket: &UdpSocket) -> io::Result<Option<(Instant, Message)>> {
        // There is no need for the address, as it is the probe's.
        let Some((length, ancillary, ())) =
            self.read_queue(socket, MsgFlags::MSG_ERRQUEUE, |_: Option<()>| ())?
        else {
            return Ok(None);
        };
        let at = ancillary.arrival(SystemTime::now(), Instant::now());
        let quoted = self.buffer.get(..length).unwrap_or_default();
        let message = match ancillary.error {
            Some(error) => error.read(quoted, at),
            None => Message::Unknown,
        };
        Ok(Some((at, message)))
    }

    /// Takes the next reply.
    fn read_reply(&mut self, socket: &UdpSocket) -> io::Result<Option<(Instant, Message)>> {
        let Some((length, ancillary, from)) =
            self.read_queue(socket, MsgFlags::empty(), ip_address)?
        else {
            return Ok(None);
        };
        let at = ancillary.arrival(SystemTime::now(), Instant::now());
        let packet = self.buffer.get(..length).unwrap_or_default();
        let echo = Echo::parse(packet).filter(|echo| self.is_ours(echo));
        let message = match echo {
            Some(echo) => Message::Ours(Incoming {
                sequence: echo.sequence,
                from,
                at,
                answer: Answer::Reply { ttl: ancillary.ttl },
            }),
            None => Message::Unknown,
        };
        Ok(Some((at, message)))
    }

    /// Takes the next message from a queue into the buffer. Returns its length, and the address that came
    /// with it.
    fn read_queue<S: SockaddrLike, A>(
        &mut self,
        socket: &UdpSocket,
        queue: MsgFlags,
        address: impl Fn(Option<S>) -> A,
    ) -> io::Result<Option<(usize, Ancillary, A)>> {
        let mut result = Ok(None);
        for _ in 0..ATTEMPTS {
            let mut control = ControlBuffer([0; 256]);
            let mut slices = [IoSliceMut::new(&mut self.buffer)];
            match recvmsg::<S>(
                socket.as_raw_fd(),
                &mut slices,
                Some(&mut control.0),
                queue | MsgFlags::MSG_DONTWAIT,
            ) {
                Ok(message) => {
                    let ancillary = Ancillary::new(message.cmsgs().into_iter().flatten());
                    return Ok(Some((message.bytes, ancillary, address(message.address))));
                }
                Err(Errno::EAGAIN) => return Ok(None),
                Err(errno) => result = Err(errno.into()),
            }
        }
        result
    }
}

fn ip_address(address: Option<SockaddrStorage>) -> Option<IpAddr> {
    let address = address?;
    let v4 = address.as_sockaddr_in().map(|address| address.ip().into());
    v4.or_else(|| {
        address
            .as_sockaddr_in6()
            .map(|address| address.ip().to_canonical())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn reader(address: &str, size: usize) -> Reader {
        Reader::new(address.parse().unwrap(), size)
    }

    #[test]
    fn requests_have_the_wanted_size() {
        let v4 = reader("192.0.2.1", 12);
        let packet = v4.request(0x1234, false);
        assert_eq!(packet[..8], [8, 0, 0, 0, 0, 0, 0x12, 0x34]);
        assert_eq!(packet[8..16], v4.token);
        assert_eq!(packet[16..], [0, 1, 2, 3]);
        let v6 = reader("2001:db8::1", 3);
        let packet = v6.request(1, false);
        assert_eq!(packet[..8], [128, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(packet[8..], v6.token[..3]);
        assert_eq!(reader("192.0.2.1", 0).request(1, true).len(), 8);
        assert_eq!(reader("192.0.2.1", 65507).request(1, true).len(), 65515);
    }

    #[test]
    fn the_checksum_can_stay_the_same() {
        let checksum = |packet: &[u8]| {
            let sum: u32 = packet
                .chunks(2)
                .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
                .sum();
            sum % 0xffff
        };
        let reader = reader("192.0.2.1", 32);
        let first = checksum(&reader.request(1, true));
        for sequence in [2, 255, 256, 0x1234, 0xffff] {
            assert_eq!(checksum(&reader.request(sequence, true)), first);
            assert_ne!(checksum(&reader.request(sequence, false)), first);
        }
    }

    #[test]
    fn only_replies_to_this_run_count() {
        let reader = reader("192.0.2.1", 16);
        let mut packet = reader.request(7, false);
        let ours = |packet: &[u8]| {
            Echo::parse(packet)
                .filter(|echo| reader.is_ours(echo))
                .map(|echo| echo.sequence)
        };
        assert_eq!(ours(&packet), None);
        packet[0] = ECHO_REPLY;
        assert_eq!(ours(&packet), Some(7));
        // Devices may cut the data, but not the token.
        assert_eq!(ours(&packet[..16]), Some(7));
        for length in 0..16 {
            assert_eq!(ours(&packet[..length]), None, "{length}");
        }
        packet[15] ^= 1;
        assert_eq!(ours(&packet), None);
        packet[15] ^= 1;
        packet[1] = 1;
        assert_eq!(ours(&packet), None);
    }

    #[test]
    fn small_replies_count() {
        for size in 0..8 {
            let reader = reader("2001:db8::1", size);
            let mut packet = reader.request(7, false);
            packet[0] = ECHO_REPLY_V6;
            let echo = Echo::parse(&packet).unwrap();
            assert!(reader.is_ours(&echo), "{size}");
        }
    }

    fn extended_error(
        origin: u8,
        icmp_type: u8,
        icmp_code: u8,
        info: u32,
    ) -> libc::sock_extended_err {
        libc::sock_extended_err {
            ee_errno: libc::EHOSTUNREACH as u32,
            ee_origin: origin,
            ee_type: icmp_type,
            ee_code: icmp_code,
            ee_pad: 0,
            ee_info: info,
            ee_data: 0,
        }
    }

    fn socket_address(family: i32) -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_family: family as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([192, 0, 2, 9]),
            },
            sin_zero: [0; 8],
        }
    }

    #[test]
    fn control_messages_are_understood() {
        let ancillary = Ancillary::new([
            ControlMessageOwned::ScmTimestampns(TimeSpec::new(5, 7)),
            ControlMessageOwned::Ipv4Ttl(63),
            ControlMessageOwned::Ipv4RecvErr(
                extended_error(libc::SO_EE_ORIGIN_ICMP, 11, 0, 0),
                Some(socket_address(libc::AF_INET)),
            ),
        ]);
        assert_eq!(ancillary.arrival, Some(UNIX_EPOCH + Duration::new(5, 7)));
        assert_eq!(ancillary.ttl, Some(63));
        let error = ancillary.error.unwrap();
        assert_eq!((error.icmp_type, error.icmp_code), (11, 0));
        assert_eq!(error.from, Some("192.0.2.9".parse().unwrap()));

        let from = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: "2001:db8::9".parse::<Ipv6Addr>().unwrap().octets(),
            },
            sin6_scope_id: 0,
        };
        let ancillary = Ancillary::new([
            ControlMessageOwned::Ipv6HopLimit(300),
            ControlMessageOwned::Ipv6RecvErr(
                extended_error(libc::SO_EE_ORIGIN_ICMP6, 3, 0, 0),
                Some(from),
            ),
        ]);
        assert_eq!(ancillary.ttl, None);
        assert_eq!(
            ancillary.error.unwrap().from,
            Some("2001:db8::9".parse().unwrap())
        );
    }

    #[test]
    fn local_errors_come_from_nobody() {
        for from in [None, Some(socket_address(libc::AF_UNSPEC))] {
            let error = extended_error(libc::SO_EE_ORIGIN_LOCAL, 0, 0, 1500);
            let ancillary = Ancillary::new([ControlMessageOwned::Ipv4RecvErr(error, from)]);
            assert_eq!(ancillary.error.unwrap().from, None);
        }
        assert_eq!(Ancillary::new([]), Ancillary::default());
    }

    #[test]
    fn arrival_times_are_plausible() {
        let now = Instant::now();
        let wall = UNIX_EPOCH + 5000 * MS;
        let arrival = |ms: u32| {
            let ancillary = Ancillary {
                arrival: Some(UNIX_EPOCH + ms * MS),
                ..Ancillary::default()
            };
            ancillary.arrival(wall, now)
        };
        assert_eq!(arrival(4970), now - 30 * MS);
        assert_eq!(arrival(5001), now);
        assert_eq!(Ancillary::default().arrival(wall, now), now);
        let late = wall + 2 * LONGEST;
        let ancillary = Ancillary {
            arrival: Some(wall),
            ..Ancillary::default()
        };
        assert_eq!(ancillary.arrival(late, now), now);
        assert_eq!(system_time(TimeSpec::new(-1, 0)), None);
        assert_eq!(system_time(TimeSpec::new(0, -1)), None);
        assert_eq!(system_time(TimeSpec::new(i64::MAX, i64::MAX)), None);
    }

    fn queued(origin: u8, icmp_type: u8, icmp_code: u8, info: u32) -> QueuedError {
        QueuedError::new(&extended_error(origin, icmp_type, icmp_code, info), None)
    }

    #[test]
    fn errors_belong_to_the_probe_that_they_quote() {
        let at = Instant::now();
        let error = queued(libc::SO_EE_ORIGIN_ICMP, 3, 4, 1400);
        let quoted = reader("192.0.2.1", 56).request(0x0102, false);
        let expected = Message::Ours(Incoming {
            sequence: 0x0102,
            from: None,
            at,
            answer: Answer::Error(ProbeError::PacketTooBig {
                mtu_bytes: Some(1400),
            }),
        });
        assert_eq!(error.read(&quoted, at), expected);
        // Old routers quote no more than this.
        assert_eq!(error.read(&quoted[..8], at), expected);
        for length in 0..8 {
            assert_eq!(error.read(&quoted[..length], at), Message::Unknown);
        }
        // A packet of the other protocol.
        let other = reader("2001:db8::1", 56).request(1, false);
        assert_eq!(error.read(&other, at), Message::Unknown);
        let error = queued(libc::SO_EE_ORIGIN_ICMP6, 1, 3, 0);
        assert!(matches!(error.read(&other, at), Message::Ours(_)));
        assert_eq!(error.read(&quoted, at), Message::Unknown);
    }

    #[test]
    fn other_queued_messages_are_not_errors_of_probes() {
        let at = Instant::now();
        let mut local = queued(libc::SO_EE_ORIGIN_LOCAL, 0, 0, 1500);
        assert_eq!(local.read(&[], at), Message::Unknown);
        local.errno = libc::EMSGSIZE as u32;
        assert_eq!(local.read(&[], at), Message::LocalMtu(1500));
        let stamp = queued(libc::SO_EE_ORIGIN_TIMESTAMPING, 0, 0, 0);
        assert_eq!(stamp.read(&[], at), Message::Unknown);
    }

    #[test]
    fn icmp_errors_have_names() {
        let v4 = |kind, code| v4_error(kind, code, 0).kind();
        assert_eq!(v4(3, 0), "network_unreachable");
        assert_eq!(v4(3, 1), "host_unreachable");
        assert_eq!(v4(3, 2), "protocol_unreachable");
        assert_eq!(v4(3, 3), "port_unreachable");
        assert_eq!(v4(3, 4), "packet_too_big");
        assert_eq!(v4(3, 13), "prohibited");
        assert_eq!(v4(3, 99), "other");
        assert_eq!(v4(4, 0), "other");
        assert_eq!(v4(11, 0), "ttl_exceeded");
        assert_eq!(v4(11, 1), "other");
        let v6 = |kind, code| v6_error(kind, code, 0).kind();
        assert_eq!(v6(1, 0), "network_unreachable");
        assert_eq!(v6(1, 1), "prohibited");
        assert_eq!(v6(1, 3), "host_unreachable");
        assert_eq!(v6(1, 4), "port_unreachable");
        assert_eq!(v6(1, 99), "other");
        assert_eq!(v6(2, 0), "packet_too_big");
        assert_eq!(v6(3, 0), "ttl_exceeded");
        assert_eq!(v6(3, 1), "other");
        assert_eq!(v6(4, 0), "other");
    }

    #[test]
    fn icmp_errors_have_details() {
        let text = |error: ProbeError| error.to_string();
        assert_eq!(
            text(v4_error(3, 4, 1492)),
            "packet too big, the MTU is 1492 bytes"
        );
        assert_eq!(text(v4_error(3, 4, 0)), "packet too big");
        assert_eq!(
            text(v6_error(2, 0, 1280)),
            "packet too big, the MTU is 1280 bytes"
        );
        assert_eq!(text(v4_error(5, 1, 0xc000_0201)), "redirected to 192.0.2.1");
        assert_eq!(text(v4_error(5, 1, 0)), "redirected");
        assert_eq!(text(v4_error(12, 3, 0)), "ICMP error of type 12, code 3");
    }

    #[test]
    fn refused_packets_have_a_reason() {
        let failure = |errno, mtu_bytes| {
            ProbeError::from(SendFailure {
                error: io::Error::from_raw_os_error(errno),
                mtu_bytes,
            })
        };
        assert_eq!(
            failure(libc::EMSGSIZE, Some(1500)),
            ProbeError::PacketTooBig {
                mtu_bytes: Some(1500)
            }
        );
        assert_eq!(
            failure(libc::ENETUNREACH, None).to_string(),
            "not sent: Network is unreachable"
        );
    }

    #[test]
    fn link_local_addresses_need_an_adapter() {
        for address in ["fe80::1", "ff02::1", "ff12::1", "ff01::1"] {
            let address: IpAddr = address.parse().unwrap();
            let without = destination(address, None);
            assert!(
                matches!(without, Err(Error::InvalidValue { .. })),
                "{without:?}"
            );
            let SocketAddr::V6(with_scope) = destination(address, Some("lo")).unwrap() else {
                panic!("IPv6");
            };
            assert_ne!(with_scope.scope_id(), 0);
        }
        for address in ["2001:db8::1", "ff05::1", "ff0e::1", "192.0.2.1"] {
            let address: IpAddr = address.parse().unwrap();
            assert_eq!(destination(address, None).unwrap().ip(), address);
        }
    }

    #[test]
    fn unspecified_addresses_are_refused() {
        for address in ["0.0.0.0", "::"] {
            let refused = destination(address.parse().unwrap(), Some("lo"));
            assert!(
                matches!(refused, Err(Error::InvalidValue { .. })),
                "{refused:?}"
            );
        }
    }

    /// Opens a socket, unless this user cannot ping.
    fn open(address: &str, size: usize) -> Option<EchoSocket> {
        EchoSocket::open(address.parse().unwrap(), None, size)
            .inspect_err(|error| eprintln!("skipped: {}", error.chain()))
            .ok()
    }

    /// Waits, but not forever.
    async fn wait(socket: &EchoSocket) {
        let ready = tokio::time::timeout(10_000 * MS, socket.ready()).await;
        ready.unwrap().unwrap();
    }

    /// Receives once.
    async fn receive(socket: &mut EchoSocket) -> (Vec<Incoming>, Instant) {
        let mut received = Vec::new();
        let until = socket.receive(|incoming| received.push(incoming)).await;
        (received, until.unwrap())
    }

    /// Whether the socket finds out that there is nothing left.
    async fn rests(socket: &mut EchoSocket) -> bool {
        assert_eq!(receive(socket).await.0, []);
        tokio::time::timeout(50 * MS, socket.ready()).await.is_err()
    }

    #[tokio::test]
    async fn a_socket_does_not_keep_the_computer_busy() {
        let Some(mut socket) = open("127.0.0.1", 56) else {
            return;
        };
        assert!(rests(&mut socket).await);
        for sequence in [1, 2] {
            let (sent, result) = socket.send(sequence);
            if let Err(failure) = result {
                eprintln!("skipped: {}", failure.error);
                return;
            }
            let received = loop {
                wait(&socket).await;
                if let Some(received) = receive(&mut socket).await.0.pop() {
                    break received;
                }
            };
            assert_eq!(received.sequence, sequence);
            assert!(received.at >= sent);
            assert!(rests(&mut socket).await);
        }
    }

    #[tokio::test]
    async fn much_at_once_does_not_keep_others_waiting() {
        let Some(mut socket) = open("127.0.0.1", 56) else {
            return;
        };
        let count = MOST_AT_ONCE as u16 + 10;
        for sequence in 1..=count {
            if let Err(failure) = socket.send(sequence).1 {
                eprintln!("skipped: {}", failure.error);
                return;
            }
        }
        // A busy computer may not be done with its replies.
        tokio::time::sleep(200 * MS).await;
        let (first, until) = receive(&mut socket).await;
        if first.len() < MOST_AT_ONCE {
            eprintln!("skipped: only {} replies", first.len());
            return;
        }
        assert_eq!(first.len(), MOST_AT_ONCE);
        // There may be replies that came later than the last one that was read.
        assert_eq!(first.last().map(|incoming| incoming.at), Some(until));
        // The rest is there, and tokio knows.
        wait(&socket).await;
        let before = Instant::now();
        let (rest, until) = receive(&mut socket).await;
        let sequences = first.iter().chain(&rest).map(|incoming| incoming.sequence);
        assert!(sequences.eq(1..=count));
        assert!(until >= before);
        assert!(rests(&mut socket).await);
    }

    #[tokio::test]
    async fn what_was_read_early_is_not_forgotten() {
        let Some(mut socket) = open("127.0.0.1", 56) else {
            return;
        };
        let incoming = Incoming {
            sequence: 7,
            from: None,
            at: Instant::now(),
            answer: Answer::Error(ProbeError::TtlExceeded),
        };
        socket.queued.push_back(incoming.clone());
        wait(&socket).await;
        assert_eq!(receive(&mut socket).await.0, [incoming]);
        assert!(rests(&mut socket).await);
    }

    #[tokio::test]
    async fn the_hops_of_multicast_are_limited_too() {
        for address in ["127.0.0.1", "::1"] {
            let Some(socket) = open(address, 56) else {
                continue;
            };
            socket.set_ttl(7).unwrap();
            let options = SockRef::from(&socket.socket);
            let (unicast, multicast) = if address.contains(':') {
                (options.unicast_hops_v6(), options.multicast_hops_v6())
            } else {
                (options.ttl_v4(), options.multicast_ttl_v4())
            };
            assert_eq!((unicast.unwrap(), multicast.unwrap()), (7, 7));
        }
    }

    #[tokio::test]
    async fn errors_end_the_wait_but_do_not_keep_the_computer_busy() {
        // This does not fit the adapter.
        let Some(mut socket) = open("::1", 65527) else {
            return;
        };
        socket.forbid_fragments().unwrap();
        for sequence in [1, 2] {
            let packet = socket.reader.request(sequence, false);
            let sent = SockRef::from(&socket.socket).send_to(&packet, &socket.destination);
            let error = sent.unwrap_err();
            if error.raw_os_error() != Some(libc::EMSGSIZE) {
                eprintln!("skipped: {error}");
                return;
            }
            wait(&socket).await;
            assert!(rests(&mut socket).await);
        }
    }

    #[tokio::test]
    async fn the_mtu_is_known_when_a_packet_is_too_big() {
        let Some(mut socket) = open("::1", 65527) else {
            return;
        };
        socket.forbid_fragments().unwrap();
        let failure = socket.send(1).1.unwrap_err();
        if failure.error.raw_os_error() != Some(libc::EMSGSIZE) {
            eprintln!("skipped: {}", failure.error);
            return;
        }
        assert!(failure.mtu_bytes.is_some());
        assert!(rests(&mut socket).await);
    }

    #[test]
    fn missing_rights_are_explained() {
        let error = not_opened(io::ErrorKind::PermissionDenied.into());
        assert!(error.to_string().contains("ping_group_range"), "{error}");
        let error = not_opened(io::Error::from_raw_os_error(libc::EAFNOSUPPORT));
        assert!(!error.to_string().contains("ping_group_range"), "{error}");
    }
}
