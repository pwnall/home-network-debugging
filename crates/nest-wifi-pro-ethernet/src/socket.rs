//! Packet sockets of Linux. The only part of this crate with unsafe code.

#![allow(unsafe_code)]

use std::io;
use std::mem::{MaybeUninit, size_of, size_of_val};
use std::os::fd::AsRawFd;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libc::{c_int, socklen_t};
use socket2::{
    Domain, MaybeUninitSlice, MsgHdrMut, SockAddr, SockAddrStorage, SockFilter, Socket, Type,
};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use crate::bytes::Reader;

/// Room for a frame. Frames that were merged by the network adapter can be larger than 64 KiB.
pub(crate) const FRAME_ROOM: usize = 256 * 1024;

/// Room for what the kernel says about a frame.
pub(crate) const CONTROL_ROOM: usize = 256;

/// Room for frames that were not read yet. The kernel limits this without saying so.
const QUEUE_ROOM: usize = 4 * 1024 * 1024;

/// What to wait for. The kernel tells that an interface went away with an error alone, and not with something
/// that could be read.
pub(crate) const FRAMES_AND_ERRORS: Interest = Interest::READABLE.add(Interest::ERROR);

/// A classic BPF program that keeps frames to several devices, and ARP. VLAN tags are not in the way, as the
/// kernel strips them.
pub(crate) const GROUPS_AND_ARP: [SockFilter; 6] = [
    // The first byte of the destination. Odd ones are for several devices.
    SockFilter::new(0x30, 0, 0, 0),
    SockFilter::new(0x45, 3, 0, 1),
    // The ether type.
    SockFilter::new(0x28, 0, 0, 12),
    SockFilter::new(0x15, 1, 0, libc::ETH_P_ARP as u32),
    SockFilter::new(0x06, 0, 0, 0),
    SockFilter::new(0x06, 0, 0, FRAME_ROOM as u32),
];

/// A received frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Received {
    /// How much of the buffer it takes.
    pub length: usize,
    /// How long it is.
    pub original_len: usize,
    /// When it came.
    pub time: Option<SystemTime>,
    /// The VLAN tag that the kernel stripped: its ether type and its content.
    pub vlan: Option<(u16, u16)>,
}

/// Creates a packet socket that gets no frames yet. Needs `CAP_NET_RAW`.
pub(crate) fn create() -> io::Result<Socket> {
    let socket = Socket::new(Domain::PACKET, Type::RAW, None)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Asks for what a capture needs to know about each frame, and for which ones.
pub(crate) fn configure(socket: &Socket, with_own_frames: bool) -> io::Result<()> {
    socket.set_recv_buffer_size(QUEUE_ROOM)?;
    enable_timestamps(socket)?;
    // VLAN tags.
    set_option(socket, libc::SOL_PACKET, libc::PACKET_AUXDATA, &1)?;
    let ignore_outgoing = c_int::from(!with_own_frames);
    let option = libc::PACKET_IGNORE_OUTGOING;
    set_option(socket, libc::SOL_PACKET, option, &ignore_outgoing)
}

pub(crate) fn enable_timestamps(socket: &Socket) -> io::Result<()> {
    set_option(socket, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &1)
}

/// Starts to queue the frames of an interface.
pub(crate) fn bind(socket: &Socket, interface: c_int) -> io::Result<()> {
    let mut storage = SockAddrStorage::zeroed();
    // SAFETY: `sockaddr_ll` is a kind of socket address, so it fits. Its fields can be zero.
    let address = unsafe { storage.view_as::<libc::sockaddr_ll>() };
    address.sll_family = libc::AF_PACKET as u16;
    // In the byte order of the network.
    address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    address.sll_ifindex = interface;
    // SAFETY: the storage has an address of this length, as set above.
    let address = unsafe { SockAddr::new(storage, length_of::<libc::sockaddr_ll>()) };
    socket.bind(&address)
}

/// Asks the interface for more frames than those for this computer. The kernel takes this back when the
/// socket is closed, however the process ends.
pub(crate) fn add_membership(socket: &Socket, interface: c_int, kind: c_int) -> io::Result<()> {
    let membership = libc::packet_mreq {
        mr_ifindex: interface,
        mr_type: kind as u16,
        mr_alen: 0,
        mr_address: [0; 8],
    };
    let option = libc::PACKET_ADD_MEMBERSHIP;
    set_option(socket, libc::SOL_PACKET, option, &membership)
}

/// How many frames were queued and dropped, and how many of them dropped, since the last call.
pub(crate) fn statistics(socket: &Socket) -> io::Result<(u32, u32)> {
    let mut statistics = libc::tpacket_stats {
        tp_packets: 0,
        tp_drops: 0,
    };
    let mut length = length_of::<libc::tpacket_stats>();
    // SAFETY: the pointers are valid for the length that is given, and any numbers are valid statistics.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_PACKET,
            libc::PACKET_STATISTICS,
            (&raw mut statistics).cast(),
            &raw mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((statistics.tp_packets, statistics.tp_drops))
}

/// Lets the async runtime tell when there are frames, or errors.
pub(crate) fn register(socket: Socket) -> io::Result<AsyncFd<Socket>> {
    // SAFETY: `Socket` owns its descriptor, and always returns the same one until it is dropped. Nothing
    // replaces the socket inside of the `AsyncFd`.
    let socket = unsafe { AsyncFd::register_with_interest(socket, FRAMES_AND_ERRORS) };
    Ok(socket?)
}

/// Receives a frame, if there is one.
pub(crate) fn receive(
    socket: &Socket,
    frame: &mut [u8],
    control: &mut [u8],
) -> io::Result<Received> {
    let room = frame.len();
    let mut buffers = [MaybeUninitSlice::new(uninit(frame))];
    let mut message = MsgHdrMut::new()
        .with_buffers(&mut buffers)
        .with_control(uninit(control));
    // The flag asks for the whole length, however much room there is.
    let original_len = socket.recvmsg(&mut message, libc::MSG_TRUNC)?;
    let control_len = message.control_len();
    let control = control.get(..control_len).unwrap_or_default();
    let (time, vlan) = read_control(control);
    Ok(Received {
        length: original_len.min(room),
        original_len,
        time,
        vlan,
    })
}

/// Reads what the kernel says about a frame: when it came, and its VLAN tag.
fn read_control(mut control: &[u8]) -> (Option<SystemTime>, Option<(u16, u16)>) {
    const HEADER: usize = size_of::<libc::cmsghdr>();
    let mut time = None;
    let mut vlan = None;
    loop {
        let mut fields = NativeFields(Reader::new(control));
        let header = (|| Some((fields.size()?, fields.int()?, fields.int()?)))();
        let Some((length, level, kind)) = header else {
            break;
        };
        let Some(data) = control.get(HEADER..length) else {
            break;
        };
        match (level, kind) {
            (libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS) => time = read_time(data),
            (libc::SOL_PACKET, libc::PACKET_AUXDATA) => vlan = read_vlan(data),
            _ => {}
        }
        // The next one is aligned.
        let next = length.next_multiple_of(size_of::<usize>());
        control = control.get(next..).unwrap_or_default();
    }
    (time, vlan)
}

/// A `timespec`.
fn read_time(data: &[u8]) -> Option<SystemTime> {
    let mut fields = NativeFields(Reader::new(data));
    let seconds = u64::try_from(fields.long()?).ok()?;
    let nanoseconds = u32::try_from(fields.long()?).ok()?;
    UNIX_EPOCH.checked_add(Duration::new(seconds, nanoseconds))
}

/// The VLAN tag in a `tpacket_auxdata`.
fn read_vlan(data: &[u8]) -> Option<(u16, u16)> {
    let mut fields = NativeFields(Reader::new(data));
    let status = fields.unsigned()?;
    let _length_and_snap_length = (fields.unsigned()?, fields.unsigned()?);
    let _offsets = (fields.short()?, fields.short()?);
    let tag = fields.short()?;
    let ether_type = fields.short()?;
    if status & libc::TP_STATUS_VLAN_VALID == 0 {
        return None;
    }
    if status & libc::TP_STATUS_VLAN_TPID_VALID == 0 {
        return Some((libc::ETH_P_8021Q as u16, tag));
    }
    Some((ether_type, tag))
}

/// Numbers the way this computer has them in memory.
struct NativeFields<'a>(Reader<'a>);

impl NativeFields<'_> {
    fn size(&mut self) -> Option<usize> {
        self.0.array().map(usize::from_ne_bytes)
    }

    fn int(&mut self) -> Option<c_int> {
        self.0.array().map(c_int::from_ne_bytes)
    }

    fn long(&mut self) -> Option<libc::c_long> {
        self.0.array().map(libc::c_long::from_ne_bytes)
    }

    fn unsigned(&mut self) -> Option<u32> {
        self.0.array().map(u32::from_ne_bytes)
    }

    fn short(&mut self) -> Option<u16> {
        self.0.array().map(u16::from_ne_bytes)
    }
}

/// A buffer that the kernel writes to.
fn uninit(buffer: &mut [u8]) -> &mut [MaybeUninit<u8>] {
    let pointer = std::ptr::from_mut(buffer) as *mut [MaybeUninit<u8>];
    // SAFETY: both have the same layout. The result is only passed to the kernel, which writes whole bytes.
    unsafe { &mut *pointer }
}

/// Sets an option of a socket. `T` has to be what the kernel expects for it, which it checks by its length.
fn set_option<T: Copy>(socket: &Socket, level: c_int, name: c_int, value: &T) -> io::Result<()> {
    // SAFETY: the pointer is valid for the length that is given.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            std::ptr::from_ref(value).cast(),
            size_of_val(value) as socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

const fn length_of<T>() -> socklen_t {
    size_of::<T>() as socklen_t
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two sockets that are connected to each other, which need no privileges. They run the same filters and
    /// the same way of receiving as packet sockets.
    fn pair() -> (Socket, Socket) {
        let (near, far) = Socket::pair(Domain::UNIX, Type::DGRAM, None).unwrap();
        far.set_nonblocking(true).unwrap();
        (near, far)
    }

    fn receive_with_room(socket: &Socket, room: usize) -> io::Result<(Received, Vec<u8>)> {
        let mut frame = vec![0; room];
        let mut control = [0; CONTROL_ROOM];
        let received = receive(socket, &mut frame, &mut control)?;
        frame.truncate(received.length);
        Ok((received, frame))
    }

    #[test]
    fn the_filter_keeps_groups_and_arp() {
        let (near, far) = pair();
        far.attach_filter(&GROUPS_AND_ARP).unwrap();
        let frame = |destination: u8, ether_type: u16| {
            let mut frame = vec![0; 60];
            frame[0] = destination;
            frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
            frame
        };
        let keeps = |frame: &[u8]| {
            near.send(frame).unwrap();
            match receive_with_room(&far, 100) {
                Ok((_, got)) => {
                    assert_eq!(got, frame);
                    true
                }
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    false
                }
            }
        };
        assert!(keeps(&frame(0xff, 0x0800)));
        assert!(keeps(&frame(0x01, 38)));
        assert!(keeps(&frame(0x33, 0x86dd)));
        assert!(keeps(&frame(0x02, 0x0806)));
        assert!(!keeps(&frame(0x02, 0x0800)));
        assert!(!keeps(&frame(0xb8, 0x86dd)));
        // Frames that are too short for what the filter looks at.
        assert!(keeps(&[0x01]));
        assert!(!keeps(&[0x02]));
    }

    #[test]
    fn frames_that_do_not_fit_are_cut_and_known_to_be() {
        let (near, far) = pair();
        near.send(&[7; 100]).unwrap();
        let (received, frame) = receive_with_room(&far, 60).unwrap();
        assert_eq!((received.length, received.original_len), (60, 100));
        assert_eq!(frame, [7; 60]);
        assert_eq!(received.vlan, None);
        let error = receive_with_room(&far, 60).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn the_kernel_tells_the_time() {
        let (near, far) = pair();
        enable_timestamps(&far).unwrap();
        let before = SystemTime::now();
        near.send(&[7; 10]).unwrap();
        let (received, _) = receive_with_room(&far, 60).unwrap();
        let time = received.time.unwrap();
        // Clocks of the kernel are read in steps.
        let slack = Duration::from_secs(1);
        assert!(time + slack >= before && time <= SystemTime::now() + slack);
    }

    #[test]
    fn other_sockets_have_no_statistics() {
        let (_near, far) = pair();
        assert!(statistics(&far).is_err());
        assert!(bind(&far, 1).is_err());
        assert!(add_membership(&far, 1, libc::PACKET_MR_ALLMULTI).is_err());
    }

    /// A control message, the way the kernel writes it.
    fn control_message(level: c_int, kind: c_int, data: &[u8]) -> Vec<u8> {
        let length = size_of::<libc::cmsghdr>() + data.len();
        let mut message = length.to_ne_bytes().to_vec();
        message.extend(level.to_ne_bytes());
        message.extend(kind.to_ne_bytes());
        message.extend(data);
        message.resize(message.len().next_multiple_of(size_of::<usize>()), 0);
        message
    }

    fn aux_data(status: u32, tag: u16, ether_type: u16) -> Vec<u8> {
        let mut data = Vec::new();
        for value in [status, 60, 60] {
            data.extend(value.to_ne_bytes());
        }
        for value in [14, 14, tag, ether_type] {
            data.extend(value.to_ne_bytes());
        }
        assert_eq!(data.len(), size_of::<libc::tpacket_auxdata>());
        data
    }

    #[test]
    fn stripped_tags_are_found() {
        let both = libc::TP_STATUS_VLAN_VALID | libc::TP_STATUS_VLAN_TPID_VALID;
        let read = |status, tag, ether_type| {
            let data = aux_data(status, tag, ether_type);
            read_control(&control_message(
                libc::SOL_PACKET,
                libc::PACKET_AUXDATA,
                &data,
            ))
            .1
        };
        assert_eq!(read(both, 0x2007, 0x88a8), Some((0x88a8, 0x2007)));
        assert_eq!(read(libc::TP_STATUS_VLAN_VALID, 7, 0), Some((0x8100, 7)));
        assert_eq!(read(0, 7, 0x8100), None);
    }

    #[test]
    fn control_messages_can_be_cut_off_or_unknown() {
        let both = libc::TP_STATUS_VLAN_VALID | libc::TP_STATUS_VLAN_TPID_VALID;
        let mut time = Vec::new();
        for value in [1_700_000_000, 5 as libc::c_long] {
            time.extend(value.to_ne_bytes());
        }
        let mut control = control_message(99, 99, &[1, 2, 3]);
        control.extend(control_message(
            libc::SOL_SOCKET,
            libc::SCM_TIMESTAMPNS,
            &time,
        ));
        control.extend(control_message(
            libc::SOL_PACKET,
            libc::PACKET_AUXDATA,
            &aux_data(both, 7, 0x8100),
        ));
        let expected = UNIX_EPOCH + Duration::new(1_700_000_000, 5);
        assert_eq!(read_control(&control), (Some(expected), Some((0x8100, 7))));
        for length in 0..control.len() {
            let (time, vlan) = read_control(&control[..length]);
            assert!(time.is_none_or(|time| time == expected));
            // The last message has padding at its end.
            assert!(vlan.is_none() || length + size_of::<usize>() > control.len());
        }
        // Lengths that lead nowhere.
        for length in [0, 1, 15, usize::MAX] {
            let mut wrong = control.clone();
            wrong[..size_of::<usize>()].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(read_control(&wrong), (None, None), "{length}");
        }
    }
}
